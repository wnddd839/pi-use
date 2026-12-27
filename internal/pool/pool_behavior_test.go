package pool

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pi-codex/internal/quota"
)

func TestAcquireBalancesSkipsCooldownAndPinsSessions(t *testing.T) {
	p := openTestPool(t)
	firstID := addTestAccount(t, p, "a@example.com", time.Now().Add(time.Hour))
	secondID := addTestAccount(t, p, "b@example.com", time.Now().Add(time.Hour))
	first, err := p.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == second.ID {
		t.Fatalf("least-recently-used selection reused %q immediately", first.ID)
	}
	pinnedA, err := p.Acquire("conversation")
	if err != nil {
		t.Fatal(err)
	}
	pinnedB, err := p.Acquire("conversation")
	if err != nil {
		t.Fatal(err)
	}
	if pinnedA.ID != pinnedB.ID {
		t.Fatalf("session affinity did not stick: %q != %q", pinnedA.ID, pinnedB.ID)
	}
	p.UnpinSession("conversation")
	p.SetCooldown(pinnedA.ID, "upstream", time.Now().Add(time.Minute), "test")
	cooled, err := p.Acquire("conversation")
	if err != nil {
		t.Fatal(err)
	}
	if cooled.ID == pinnedA.ID {
		t.Fatal("cooling pinned account was selected")
	}
	if err := p.SetEnabled(firstID, false); err != nil {
		t.Fatal(err)
	}
	if err := p.SetEnabled(secondID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Acquire(""); err != ErrNoAvailableAccounts {
		t.Fatalf("expected no-account error, got %v", err)
	}
}

func TestSetCooldownPersistsControlPlaneState(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "durable-cooldown@example.com", time.Now().Add(time.Hour))
	until := time.Now().Add(7 * time.Minute).UTC().Truncate(time.Second)
	if err := p.SetCooldown(id, "quota", until, "quota exhausted"); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenWithClock(p.Path(), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	account, ok := reopened.Get(id)
	if !ok || account.CooldownSource != "quota" || !account.CooldownUntil.Equal(until) {
		t.Fatalf("cooldown did not survive reload: %+v ok=%v", account, ok)
	}
}

func TestUpdateQuotaClearsOnlyQuotaCooldown(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "quota@example.com", time.Now().Add(time.Hour))
	reset := time.Now().Add(15 * time.Minute)
	exhausted := quota.Snapshot{
		Allowed: true, LimitReached: true,
		PrimaryWindow: &quota.RateWindow{UsedPercent: 100, ResetAt: reset},
	}
	if err := p.UpdateQuota(id, exhausted); err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(id)
	if account.CooldownSource != "quota" || !account.CooldownUntil.Equal(reset) {
		t.Fatalf("quota cooldown incorrect: %+v", account)
	}
	healthy := quota.Snapshot{Allowed: true, LimitReached: false, PrimaryWindow: &quota.RateWindow{UsedPercent: 10}}
	if err := p.UpdateQuota(id, healthy); err != nil {
		t.Fatal(err)
	}
	account, _ = p.Get(id)
	if !account.CooldownUntil.IsZero() {
		t.Fatalf("healthy quota did not clear quota cooldown: %+v", account)
	}
	upstreamUntil := time.Now().Add(time.Minute)
	p.SetCooldown(id, "upstream", upstreamUntil, "upstream unavailable")
	if err := p.UpdateQuota(id, healthy); err != nil {
		t.Fatal(err)
	}
	account, _ = p.Get(id)
	if account.CooldownSource != "upstream" || !account.CooldownUntil.Equal(upstreamUntil) {
		t.Fatalf("healthy quota incorrectly cleared upstream cooldown: %+v", account)
	}
}

func TestStaleQuotaSnapshotDoesNotDeprioritizeAccount(t *testing.T) {
	fetchedAt := time.Now()
	clock := fetchedAt
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	// fill_first prefers the earliest-created account; the stale account is
	// created first so natural order picks it unless quotaEmpty forces it last.
	staleID := addTestAccount(t, p, "stale@example.com", clock.Add(time.Hour))
	// the mutable clock is frozen, so step it to keep CreatedAt ordering
	// deterministic (fill_first ties break on random IDs otherwise)
	clock = clock.Add(time.Second)
	_ = addTestAccount(t, p, "other@example.com", clock.Add(time.Hour))
	stale := quota.Snapshot{
		Allowed: true, LimitReached: true, FetchedAt: fetchedAt,
		PrimaryWindow: &quota.RateWindow{UsedPercent: 100, ResetAt: fetchedAt.Add(time.Hour)},
	}
	if err := p.UpdateQuotaIfVersion(staleID, 0, stale); err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(staleID)
	if account.Quota == nil {
		t.Fatal("quota snapshot not stored")
	}
	// advance past the window reset: the quota cooldown has expired, and the
	// now-stale snapshot must not keep the account sorted last either
	clock = fetchedAt.Add(2 * time.Hour)
	got, err := p.AcquireWith("", Selection{Strategy: StrategyFillFirst})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != staleID {
		t.Fatalf("stale-quota account not in natural order, picked %q", got.ID)
	}

	// control: while the window is still active the exhausted account sorts last
	clock2 := fetchedAt
	p2, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return clock2 })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p2.Close() }()
	staleID2 := addTestAccount(t, p2, "stale@example.com", fetchedAt.Add(time.Hour))
	clock2 = clock2.Add(time.Second)
	otherID2 := addTestAccount(t, p2, "other@example.com", fetchedAt.Add(time.Hour))
	if err := p2.UpdateQuotaIfVersion(staleID2, 0, stale); err != nil {
		t.Fatal(err)
	}
	clock2 = fetchedAt.Add(30 * time.Minute)
	got, err = p2.AcquireWith("", Selection{Strategy: StrategyFillFirst})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != otherID2 {
		t.Fatalf("active exhausted account must sort last, picked %q (want %q)", got.ID, otherID2)
	}
}

func TestExportSanitizedHidesSecretsAndFullExportRoundTrips(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "export@example.com", time.Now().Add(time.Hour))
	proxy := "socks5h://user:secret@example.com:1080"
	if err := p.Patch(id, PatchFields{Proxy: &proxy}); err != nil {
		t.Fatal(err)
	}
	sanitized, err := p.Export(false)
	if err != nil {
		t.Fatal(err)
	}
	text := string(sanitized)
	for _, secret := range []string{"access-export@example.com", "refresh-export@example.com", "secret@example.com"} {
		if strings.Contains(text, secret) {
			t.Fatalf("sanitized export leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "user:***@example.com") {
		t.Fatalf("proxy password was not masked: %s", text)
	}
	full, err := p.Export(true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(full), "refresh-export@example.com") {
		t.Fatal("full export does not contain backup credential material")
	}

	reopened := openTestPool(t)
	result, err := reopened.ImportAccounts(full)
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 1 || result.Updated != 0 {
		t.Fatalf("unexpected import result: %+v", result)
	}
	accounts := reopened.List()
	if len(accounts) != 1 || accounts[0].RefreshToken != "refresh-export@example.com" {
		t.Fatalf("full export did not round-trip: %+v", accounts)
	}
}

func TestImportDeduplicatesByEmail(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "dedupe@example.com", time.Now().Add(time.Hour))
	body, _ := json.Marshal([]map[string]any{{
		"email": "dedupe@example.com", "accessToken": "new-access", "refreshToken": "new-refresh", "clientId": "oaiapp_new", "enabled": true,
	}})
	result, err := p.ImportAccounts(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Updated != 1 || len(p.List()) != 1 {
		t.Fatalf("dedupe failed: %+v accounts=%d", result, len(p.List()))
	}
	account, _ := p.Get(id)
	if account.AccessToken != "new-access" || account.RefreshToken != "new-refresh" {
		t.Fatalf("existing credentials were not updated: %+v", account)
	}
}

func TestFailureMessagesRedactStoredCredentials(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "redact@example.com", time.Now().Add(time.Hour))
	proxy := "http://user:proxy-password@example.com:8080"
	webToken := "web-secret-token"
	if err := p.Patch(id, PatchFields{Proxy: &proxy, WebSessionToken: &webToken}); err != nil {
		t.Fatal(err)
	}
	p.RecordFailure(id, "transient", 503, 0, "access-redact@example.com refresh-redact@example.com web-secret-token proxy-password http://user:proxy-password@example.com:8080")
	account, _ := p.Get(id)
	for _, secret := range []string{"access-redact@example.com", "refresh-redact@example.com", "web-secret-token", "proxy-password"} {
		if strings.Contains(account.Stats.LastError, secret) {
			t.Fatalf("failure message leaked %q: %q", secret, account.Stats.LastError)
		}
	}
	if !strings.Contains(account.Stats.LastError, "[redacted]") || !strings.Contains(account.Stats.LastError, "user:***@example.com") {
		t.Fatalf("failure message was not redacted as expected: %q", account.Stats.LastError)
	}
}

func TestHealthAwareSelectionAndInFlightBalancing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := now
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	firstID := addTestAccount(t, p, "first@example.com", clock.Add(time.Hour))
	clock = clock.Add(time.Second)
	secondID := addTestAccount(t, p, "second@example.com", clock.Add(time.Hour))

	// Degrading firstID must demote it below healthy secondID even under fill_first.
	p.RecordFailure(firstID, "transient", 503, 10*time.Millisecond, "503")
	if got := p.ConsecutiveFailures(firstID); got != 1 {
		t.Fatalf("ConsecutiveFailures = %d, want 1", got)
	}
	picked, release, err := p.AcquireInFlight("", Selection{Strategy: StrategyFillFirst}, nil)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if picked.ID != secondID {
		t.Fatalf("degraded account picked ahead of healthy account: got %q, want %q", picked.ID, secondID)
	}

	// Recording a success clears the degraded streak and restores fill_first order.
	p.RecordSuccess(firstID, 5*time.Millisecond)
	if got := p.ConsecutiveFailures(firstID); got != 0 {
		t.Fatalf("ConsecutiveFailures after success = %d, want 0", got)
	}
	picked, release, err = p.AcquireInFlight("", Selection{Strategy: StrategyFillFirst}, nil)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if picked.ID != firstID {
		t.Fatalf("recovered account did not resume fill_first order: got %q, want %q", picked.ID, firstID)
	}

	// Under round_robin, holding an in-flight lease on one account routes
	// concurrent requests to the idle account first.
	firstLease, releaseFirst, err := p.AcquireInFlight("", Selection{Strategy: StrategyRoundRobin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	secondLease, releaseSecond, err := p.AcquireInFlight("", Selection{Strategy: StrategyRoundRobin}, nil)
	if err != nil {
		releaseFirst()
		t.Fatal(err)
	}
	if firstLease.ID == secondLease.ID {
		releaseFirst()
		releaseSecond()
		t.Fatalf("in-flight load was not balanced: both picked %q", firstLease.ID)
	}
	// Release secondLease while keeping firstLease busy: next acquire must pick secondLease's account.
	releaseSecond()
	thirdLease, releaseThird, err := p.AcquireInFlight("", Selection{Strategy: StrategyRoundRobin}, nil)
	if err != nil {
		releaseFirst()
		t.Fatal(err)
	}
	releaseFirst()
	releaseThird()
	if thirdLease.ID != secondLease.ID {
		t.Fatalf("idle account not preferred over busy account: got %q, want %q", thirdLease.ID, secondLease.ID)
	}

	// Session pinned to firstID must automatically unpin when firstID's quota
	// snapshot becomes exhausted (quotaEmpty), moving straight to secondID.
	pinned, releasePinned, err := p.AcquireInFlight("sticky-session", Selection{Strategy: StrategyFillFirst}, nil)
	if err != nil {
		t.Fatal(err)
	}
	releasePinned()
	if pinned.ID != firstID {
		t.Fatalf("expected pin on firstID, got %q", pinned.ID)
	}
	if err := p.UpdateQuota(firstID, quota.Snapshot{
		Allowed:         false,
		LimitReached:    true,
		FetchedAt:       clock,
		PrimaryWindow:   &quota.RateWindow{UsedPercent: 20, ResetAt: clock.Add(2 * time.Hour)},
		SecondaryWindow: &quota.RateWindow{UsedPercent: 100, ResetAt: clock.Add(72 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	moved, releaseMoved, err := p.AcquireInFlight("sticky-session", Selection{Strategy: StrategyFillFirst}, nil)
	if err != nil {
		t.Fatal(err)
	}
	releaseMoved()
	if moved.ID != secondID {
		t.Fatalf("exhausted pinned account was not unpinned: got %q, want %q", moved.ID, secondID)
	}
}

func TestCooldownExpiryRestoresSelectionWithoutLosingBackoff(test *testing.T) {
	for _, strategy := range []string{StrategyFillFirst, StrategyRoundRobin, StrategyLeastUsage} {
		test.Run(strategy, func(test *testing.T) {
			now := time.Now().UTC()
			accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
			if err != nil {
				test.Fatal(err)
			}
			defer func() { _ = accounts.Close() }()
			primary := addTestAccount(test, accounts, "primary@example.com", now.Add(time.Hour))
			backup := addTestAccount(test, accounts, "backup@example.com", now.Add(time.Hour))
			selection := Selection{Accounts: []string{primary, backup}, Strategy: strategy}
			acquire := func(session string, scope Selection, tried map[string]bool, want string) func() {
				test.Helper()
				account, release, err := accounts.AcquireInFlight(session, scope, tried)
				if err != nil || account.ID != want {
					test.Fatalf("session %q: got %q, %v, want %q", session, account.ID, err, want)
				}
				return release
			}
			acquire("existing", Selection{Accounts: []string{primary}}, nil, primary)()
			accounts.RecordFailure(primary, "quota", 429, time.Second, "quota")
			if err := accounts.SetUpstreamCooldown(primary, "quota", now.Add(10*time.Second), "quota", false); err != nil {
				test.Fatal(err)
			}
			accounts.RecordFailure(primary, "quota", 429, time.Second, "overlapping quota")
			if err := accounts.SetUpstreamCooldown(primary, "quota", now.Add(5*time.Second), "quota", false); err != nil {
				test.Fatal(err)
			}
			if account, ok := accounts.Get(primary); !ok || !account.UpstreamCooldownUntil.Equal(now.Add(10*time.Second)) {
				test.Fatal("shorter concurrent cooldown replaced the longer one")
			}
			if err := accounts.UpdateQuota(primary, quota.Snapshot{
				FetchedAt: now, LimitReached: true,
				PrimaryWindow: &quota.RateWindow{UsedPercent: 100, ResetAt: now.Add(20 * time.Second)},
			}); err != nil {
				test.Fatal(err)
			}
			now = now.Add(10 * time.Second)
			acquire("existing", selection, nil, backup)()
			if summary := accounts.Summary(); summary.Cooling != 1 || summary.Healthy != 1 {
				test.Fatalf("shorter cooldown ended too early: %+v", summary)
			}
			now = now.Add(10 * time.Second)
			if summary := accounts.Summary(); summary.Cooling != 0 || summary.Healthy != 2 {
				test.Fatalf("expired account missing from healthy count: %+v", summary)
			}
			acquire("existing", selection, nil, backup)()
			acquire("", Selection{Accounts: []string{backup}}, nil, backup)()
			acquire("", selection, map[string]bool{primary: true}, backup)()
			release := acquire("new", selection, nil, primary)
			defer release()
			if got := accounts.ConsecutiveFailures(primary); got != 2 {
				test.Fatalf("expiry discarded backoff history: %d", got)
			}
			acquire("parallel", selection, nil, backup)()
			acquire("new", selection, nil, primary)()
			acquire("", Selection{Accounts: []string{primary}}, nil, primary)()
			release()
			accounts.RecordSuccess(primary, time.Second)
			if got := accounts.ConsecutiveFailures(primary); got != 0 {
				test.Fatalf("success did not reset failures: %d", got)
			}
			if strategy == StrategyFillFirst {
				acquire("", selection, nil, primary)()
			}
		})
	}
}

func TestUntimedQuotaExpiresWithoutNewSnapshot(test *testing.T) {
	now := time.Now().UTC()
	accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	primary := addTestAccount(test, accounts, "primary@example.com", now.Add(time.Hour))
	backup := addTestAccount(test, accounts, "backup@example.com", now.Add(time.Hour))
	selection := Selection{Accounts: []string{primary, backup}, Strategy: StrategyFillFirst}
	accounts.MergeLiveRateLimits(primary, &quota.RateWindow{UsedPercent: 100}, nil, now)
	if picked, err := accounts.AcquireWith("", selection); err != nil || picked.ID != backup {
		test.Fatalf("no fallback cooldown: got %q, %v", picked.ID, err)
	}
	now = now.Add(9 * time.Minute)
	accounts.MergeLiveRateLimits(primary, nil, &quota.RateWindow{UsedPercent: 10}, now)
	if account, ok := accounts.Get(primary); !ok || !account.QuotaCooldownUntil.Equal(now.Add(time.Minute)) {
		test.Fatal("unrelated partial update extended the fallback cooldown")
	}
	now = now.Add(time.Minute)
	if picked, err := accounts.AcquireWith("new", selection); err != nil || picked.ID != primary {
		test.Errorf("expired fallback still demoted primary: got %q, %v", picked.ID, err)
	}
	accounts.MergeLiveRateLimits(primary, nil, &quota.RateWindow{UsedPercent: 15, ResetAt: now.Add(time.Hour)}, now)
	if picked, err := accounts.AcquireWith("new", selection); err != nil || picked.ID != primary {
		test.Fatalf("partial update revived expired quota: got %q, %v", picked.ID, err)
	}
	accounts.MergeLiveRateLimits(primary, &quota.RateWindow{UsedPercent: 100}, &quota.RateWindow{UsedPercent: 100, ResetAt: now.Add(24 * time.Hour)}, now)
	accounts.MergeLiveRateLimits(primary, nil, &quota.RateWindow{UsedPercent: 5}, now)
	if account, ok := accounts.Get(primary); !ok || !account.QuotaCooldownUntil.Equal(now.Add(10*time.Minute)) {
		test.Fatal("untimed quota inherited a recovered window's reset")
	}
}

func TestFailureWithoutCooldownOnlyTemporarilyDemotesAccount(test *testing.T) {
	now := time.Now().UTC()
	accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	primary := addTestAccount(test, accounts, "primary@example.com", now.Add(time.Hour))
	backup := addTestAccount(test, accounts, "backup@example.com", now.Add(time.Hour))
	selection := Selection{Accounts: []string{primary, backup}, Strategy: StrategyFillFirst}
	accounts.RecordFailure(primary, "transient", 503, time.Second, "models probe failed")
	if picked, err := accounts.AcquireWith("", selection); err != nil || picked.ID != backup {
		test.Fatalf("recent failure did not demote primary: got %q, %v", picked.ID, err)
	}
	now = now.Add(time.Minute)
	if picked, err := accounts.AcquireWith("", selection); err != nil || picked.ID != primary {
		test.Fatalf("old failure still demoted primary: got %q, %v", picked.ID, err)
	}
}

func TestCalibrateQuotaRefinesEstimatedCooldownAndClearCooldown(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	id1 := addTestAccount(t, p, "cal1@example.com", now.Add(time.Hour))
	id2 := addTestAccount(t, p, "cal2@example.com", now.Add(time.Hour))

	// Estimated 10m 429 fallback is replaced by exact 4h exhausted window reset.
	if err := p.SetUpstreamCooldown(id1, "quota", now.Add(10*time.Minute), "HTTP 429 [backoff]", true); err != nil {
		t.Fatal(err)
	}
	exactReset := now.Add(4 * time.Hour)
	if err := p.CalibrateQuotaIfVersion(id1, 0, quota.Snapshot{
		Allowed:       false,
		LimitReached:  true,
		FetchedAt:     now,
		PrimaryWindow: &quota.RateWindow{UsedPercent: 100, ResetAt: exactReset},
	}, false); err != nil {
		t.Fatal(err)
	}
	acc1, _ := p.Get(id1)
	if acc1.CooldownSource != "quota" || !acc1.CooldownUntil.Equal(exactReset) || !acc1.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("calibrated exhausted cooldown = source=%q until=%v upstream=%v, want quota/%v/zero", acc1.CooldownSource, acc1.CooldownUntil, acc1.UpstreamCooldownUntil, exactReset)
	}

	// Estimated 10m 429 fallback when web quota reports healthy:
	// auto calibration caps to 30s; manual refresh clears completely.
	if err := p.SetUpstreamCooldown(id2, "quota", now.Add(10*time.Minute), "HTTP 429 [backoff]", true); err != nil {
		t.Fatal(err)
	}
	healthy := quota.Snapshot{
		Allowed:       true,
		LimitReached:  false,
		FetchedAt:     now,
		PrimaryWindow: &quota.RateWindow{UsedPercent: 15, ResetAt: now.Add(4 * time.Hour)},
	}
	if err := p.CalibrateQuotaIfVersion(id2, 0, healthy, false); err != nil {
		t.Fatal(err)
	}
	acc2, _ := p.Get(id2)
	if !acc2.UpstreamCooldownUntil.Equal(now.Add(30 * time.Second)) {
		t.Fatalf("auto calibration healthy cap = %v, want %v", acc2.UpstreamCooldownUntil, now.Add(30*time.Second))
	}
	if err := p.CalibrateQuotaIfVersion(id2, 0, healthy, true); err != nil {
		t.Fatal(err)
	}
	acc2, _ = p.Get(id2)
	if !acc2.CooldownUntil.IsZero() {
		t.Fatalf("manual healthy calibration did not clear estimated quota cooldown: %v", acc2.CooldownUntil)
	}

	// ClearNonQuotaCooldown clears transient/auth/account cooldowns, never quota.
	if err := p.SetUpstreamCooldown(id2, "transient", now.Add(5*time.Minute), "HTTP 503", false); err != nil {
		t.Fatal(err)
	}
	if err := p.CalibrateQuotaIfVersion(id2, 0, healthy, true); err != nil {
		t.Fatal(err)
	}
	acc2, _ = p.Get(id2)
	if acc2.UpstreamCooldownUntil.IsZero() {
		t.Fatal("manual quota calibration must not clear transient cooldown")
	}
	if err := p.ClearNonQuotaCooldown(id2); err != nil {
		t.Fatal(err)
	}
	acc2, _ = p.Get(id2)
	if !acc2.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("ClearNonQuotaCooldown did not clear transient cooldown: %v", acc2.UpstreamCooldownUntil)
	}

	// Quota cooldown survives ClearNonQuotaCooldown, but ClearCooldown clears everything.
	if err := p.SetUpstreamCooldown(id1, "quota", now.Add(15*time.Minute), "HTTP 429", false); err != nil {
		t.Fatal(err)
	}
	p.RecordFailure(id1, "quota", 429, 0, "429")
	if err := p.ClearNonQuotaCooldown(id1); err != nil {
		t.Fatal(err)
	}
	acc1, _ = p.Get(id1)
	if acc1.UpstreamCooldownUntil.IsZero() {
		t.Fatal("ClearNonQuotaCooldown must preserve quota cooldown")
	}
	if err := p.ClearCooldown(id1); err != nil {
		t.Fatal(err)
	}
	acc1, _ = p.Get(id1)
	if !acc1.CooldownUntil.IsZero() || !acc1.UpstreamCooldownUntil.IsZero() || !acc1.QuotaCooldownUntil.IsZero() || p.ConsecutiveFailures(id1) != 0 {
		t.Fatalf("ClearCooldown did not clear all slots: %+v failures=%d", acc1, p.ConsecutiveFailures(id1))
	}
}

func TestUpstreamCooldownSurvivesRestartAndProbe(test *testing.T) {
	for _, sample := range []struct {
		category  string
		estimated bool
	}{
		{"quota", false}, {"quota", true}, {"transient", false},
	} {
		accounts := openTestPool(test)
		id := addTestAccount(test, accounts, "probe@example.com", time.Now().Add(time.Hour))
		if err := accounts.SetUpstreamCooldown(id, sample.category, time.Now().Add(time.Hour), "upstream failure", sample.estimated); err != nil {
			test.Fatal(err)
		}
		if err := accounts.Close(); err != nil {
			test.Fatal(err)
		}
		reopened, err := Open(accounts.Path())
		if err != nil {
			test.Fatal(err)
		}
		test.Cleanup(func() { _ = reopened.Close() })
		if err := reopened.ClearNonQuotaCooldown(id); err != nil {
			test.Fatal(err)
		}
		_, err = reopened.Acquire("")
		if sample.category == "quota" && !errors.Is(err, ErrNoAvailableAccounts) || sample.category == "transient" && err != nil {
			test.Errorf("after probe: category=%s estimated=%v acquire=%v", sample.category, sample.estimated, err)
		}
		if err := reopened.CalibrateQuotaIfVersion(id, 0, quota.Snapshot{Allowed: true}, true); err != nil {
			test.Fatal(err)
		}
		account, _ := reopened.Get(id)
		if blocked := !account.CooldownUntil.IsZero(); blocked != (sample.category == "quota" && !sample.estimated) {
			test.Errorf("after calibration: category=%s estimated=%v blocked=%v", sample.category, sample.estimated, blocked)
		}
	}
}

func TestLegacyQuotaCooldownSurvivesProbe(test *testing.T) {
	accounts := openTestPool(test)
	id := addTestAccount(test, accounts, "legacy@example.com", time.Now().Add(time.Hour))
	accounts.accounts[id].UpstreamCooldownUntil = time.Now().Add(time.Hour)
	accounts.accounts[id].UpstreamCooldownReason = "upstream HTTP 429 (quota, retry-after)"
	if err := accounts.Close(); err != nil {
		test.Fatal(err)
	}
	reopened, err := Open(accounts.Path())
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if err := reopened.ClearNonQuotaCooldown(id); err != nil {
		test.Fatal(err)
	}
	if _, err := reopened.Acquire(""); !errors.Is(err, ErrNoAvailableAccounts) {
		test.Fatalf("legacy quota cooldown lost: %v", err)
	}
}

func TestPartialLiveUpdateDiscardsExpiredWindow(test *testing.T) {
	now := time.Now().UTC()
	accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "pool.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	id := addTestAccount(test, accounts, "single@example.com", now.Add(time.Hour))
	accounts.MergeLiveRateLimits(id, &quota.RateWindow{UsedPercent: 100, ResetAt: now.Add(time.Minute)}, nil, now)
	now = now.Add(2 * time.Minute)
	if _, err := accounts.Acquire(""); err != nil {
		test.Fatal(err)
	}
	accounts.MergeLiveRateLimits(id, nil, &quota.RateWindow{UsedPercent: 20, ResetAt: now.Add(96 * time.Hour)}, now)
	account, _ := accounts.Get(id)
	if _, err := accounts.Acquire(""); err != nil || account.Quota.RemainingPercent != 80 {
		test.Fatalf("expired window revived: acquire=%v cooldown=%v remaining=%v", err, account.CooldownUntil, account.Quota.RemainingPercent)
	}
	accounts.MergeLiveRateLimits(id, nil, &quota.RateWindow{UsedPercent: 100}, now)
	account, _ = accounts.Get(id)
	if !account.CooldownUntil.Equal(now.Add(96 * time.Hour)) {
		test.Fatalf("used-only update dropped active reset: %v", account.CooldownUntil)
	}
}

func TestMergeLiveRateLimitsTriggersCooldownAtFullWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	id := addTestAccount(t, p, "live@example.com", now.Add(time.Hour))
	if err := p.SetUpstreamCooldown(id, "quota", now.Add(10*time.Minute), "HTTP 429 [backoff]", true); err != nil {
		t.Fatal(err)
	}
	reset5h := now.Add(3 * time.Hour)
	reset7d := now.Add(96 * time.Hour)
	p.MergeLiveRateLimits(id,
		&quota.RateWindow{UsedPercent: 30, LimitWindowSeconds: 18000, ResetAt: reset5h},
		&quota.RateWindow{UsedPercent: 100, LimitWindowSeconds: 604800, ResetAt: reset7d},
		now,
	)
	acc, _ := p.Get(id)
	if acc.CooldownSource != "quota" || !acc.CooldownUntil.Equal(reset7d) || !acc.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("live rate limit merge produced source=%q until=%v upstream=%v, want quota/%v/zero", acc.CooldownSource, acc.CooldownUntil, acc.UpstreamCooldownUntil, reset7d)
	}
}
