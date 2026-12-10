package pool

import (
	"encoding/json"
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
