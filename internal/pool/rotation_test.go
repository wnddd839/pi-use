package pool

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRotationCountsCooldownRoundsAcrossRestart(test *testing.T) {
	now := time.Date(2026, 12, 20, 23, 59, 0, 0, time.Local)
	clock := func() time.Time { return now }
	path := filepath.Join(test.TempDir(), "state.json")
	accounts, err := OpenWithClock(path, time.Hour, clock)
	if err != nil {
		test.Fatal(err)
	}
	id := addTestAccount(test, accounts, "primary@example.com", now.Add(24*time.Hour))
	accounts.EnableRecovery()
	limited := func(delay time.Duration) {
		test.Helper()
		if err := accounts.SetGenerationCooldown(id, "quota", now.Add(delay), "quota", false, "gpt-5"); err != nil {
			test.Fatal(err)
		}
	}
	limited(2 * time.Minute)
	firstLimit := now
	now = now.Add(time.Minute)
	limited(time.Minute)
	snapshot, _ := accounts.Get(id)
	if stats := snapshot.RotationSummary(now); stats.Rounds != 1 || stats.Days[6].Rounds != 0 || !stats.LastLimitAt.Equal(firstLimit) {
		test.Fatalf("duplicate 429 counted a new five-hour quota after midnight: %+v", stats)
	}
	if err := accounts.Close(); err != nil {
		test.Fatal(err)
	}
	accounts, err = OpenWithClock(path, time.Hour, clock)
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	accounts.EnableRecovery()
	now = now.Add(time.Minute)
	before, _ := accounts.Get(id)
	if err := accounts.FinishRecovery(before, RecoveryResult{Category: "quota", RetryAt: now.Add(time.Minute)}); err != nil {
		test.Fatal(err)
	}
	now = now.Add(time.Minute)
	probe, _ := accounts.Get(id)
	if err := accounts.FinishRecovery(probe, RecoveryResult{}); err != nil {
		test.Fatal(err)
	}
	limited(time.Minute)
	account, _ := accounts.Get(id)
	stats := account.RotationSummary(now)
	if stats.Rounds != 2 || stats.Days[5].Rounds != 1 || stats.Days[6].Rounds != 1 || !stats.LastLimitAt.Equal(now) {
		test.Fatalf("unexpected rotation history: %+v", stats)
	}
	if err := accounts.ClearCooldown(id); err != nil {
		test.Fatal(err)
	}
	limited(time.Minute)
	account, _ = accounts.Get(id)
	if got := account.RotationSummary(now.AddDate(0, 0, 6)); got.Rounds != 2 {
		test.Fatalf("expired day leaked into 7-day counts: %+v", got)
	}
	if got := account.RotationSummary(now.AddDate(0, 0, 7)); got.Rounds != 0 {
		test.Fatalf("inactive account retained expired stats: %+v", got)
	}
}

func TestRotationExcludesProbesAndQuotaSnapshots(test *testing.T) {
	accounts := openTestPool(test)
	id := addTestAccount(test, accounts, "probe@example.com", time.Now().Add(time.Hour))
	accounts.RecordFailure(id, "quota", 429, time.Second, "model list")
	if err := accounts.SetCooldown(id, "quota", time.Now().Add(time.Minute), "snapshot"); err != nil {
		test.Fatal(err)
	}
	account, _ := accounts.Get(id)
	if got := Public(account, "").Rotation; got.Rounds != 0 || got.Switches != 0 {
		test.Fatalf("non-generation limit counted: %+v", got)
	}
}

func TestRoundRobinCyclesWhenTimestampsTie(test *testing.T) {
	now := time.Now()
	accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	for _, email := range []string{"one@example.com", "two@example.com", "three@example.com"} {
		addTestAccount(test, accounts, email, now.Add(time.Hour))
	}
	for range 3 {
		seen := make(map[string]bool)
		for range 3 {
			pick, err := accounts.AcquireWith("", Selection{Strategy: StrategyRoundRobin})
			if err != nil || seen[pick.ID] {
				test.Fatalf("picked %q twice in a rotation: %v", pick.ID, err)
			}
			seen[pick.ID] = true
		}
	}
}

func TestLeastUsagePrefersFewerTokensAcrossRestartAndMidnight(test *testing.T) {
	now := time.Date(2026, 12, 20, 23, 55, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	path := filepath.Join(test.TempDir(), "state.json")
	accounts, err := OpenWithClock(path, time.Hour, clock)
	if err != nil {
		test.Fatal(err)
	}
	heavy := addTestAccount(test, accounts, "heavy@example.com", now.Add(24*time.Hour))
	light := addTestAccount(test, accounts, "light@example.com", now.Add(24*time.Hour))
	addTestAccount(test, accounts, "outside@example.com", now.Add(24*time.Hour))
	selection := Selection{Strategy: StrategyLeastUsage, Accounts: []string{heavy, light}}
	accounts.RecordGenerationSuccess(heavy, time.Second, 100, 900)
	now = now.Add(10 * time.Minute)
	for range 3 {
		accounts.RecordGenerationSuccess(light, time.Second, 40, 10)
	}
	if err := accounts.Close(); err != nil {
		test.Fatal(err)
	}
	accounts, err = OpenWithClock(path, time.Hour, clock)
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	pick := func(session string, want string) func() {
		test.Helper()
		chosen, release, err := accounts.AcquireInFlight(session, selection, nil)
		if err != nil || chosen.ID != want {
			test.Fatalf("got %q, %v, want %q", chosen.ID, err, want)
		}
		return release
	}
	releaseLight := pick("", light)
	pick("", heavy)()
	releaseLight()
	pick("", light)()
	snapshot, _ := accounts.Get(light)
	if got := snapshot.RotationSummary(now).Recent5h; got.Tokens != 150 || got.Completed != 3 {
		test.Fatalf("unexpected recent usage: %+v", got)
	}
	accounts.RecordGenerationSuccess(light, time.Second, 100, 50)
	if snapshot.RotationSummary(now).Recent5h.Tokens != 150 {
		test.Fatal("later usage mutated a snapshot")
	}
	now = now.Add(4*time.Hour + 50*time.Minute)
	pick("", heavy)()
}

func TestLeastUsageBalancesMissingTokenCountsAndCapsHistory(test *testing.T) {
	now := time.Now()
	accounts, err := OpenWithClock(filepath.Join(test.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	first := addTestAccount(test, accounts, "first@example.com", now.Add(24*time.Hour))
	second := addTestAccount(test, accounts, "second@example.com", now.Add(24*time.Hour))
	selection := Selection{Strategy: StrategyLeastUsage, Accounts: []string{first, second}}
	accounts.RecordGenerationSuccess(first, time.Second, 0, 0)
	accounts.RecordSuccess(second, time.Second)
	selected, err := accounts.AcquireWith("", selection)
	if err != nil || selected.ID != second {
		test.Fatalf("expected fewer completed generations to win: %q %v", selected.ID, err)
	}
	accounts.RecordGenerationSuccess(first, time.Second, 0, 0)
	accounts.RecordGenerationSuccess(second, time.Second, 800, 200)
	selected, err = accounts.Acquire("")
	if err != nil || selected.ID != second {
		test.Fatalf("missing usage treated as permanently free: %q %v", selected.ID, err)
	}
	for range 120 {
		now = now.Add(5 * time.Minute)
		accounts.RecordGenerationSuccess(first, time.Second, 1, 2)
	}
	snapshot, _ := accounts.Get(first)
	if got := snapshot.RotationSummary(now).Recent5h; len(snapshot.UsageBuckets) != 60 || got.Completed != 60 || got.Tokens != 180 {
		test.Fatalf("unbounded or inaccurate rolling window: %d buckets, %+v", len(snapshot.UsageBuckets), got)
	}
	selection.Strategy = StrategyFillFirst
	selected, err = accounts.AcquireWith("", selection)
	if err != nil || selected.ID != first {
		test.Fatalf("explicit fill-first order changed: %q %v", selected.ID, err)
	}
}

func TestRotationHistoryDoesNotFollowReplacementIdentity(test *testing.T) {
	accounts := openTestPool(test)
	id := addTestAccount(test, accounts, "old@example.com", time.Now().Add(time.Hour))
	accounts.RecordGenerationSuccess(id, time.Second, 10, 20)
	if err := accounts.SetGenerationCooldown(id, "quota", time.Now().Add(time.Hour), "quota", false, "gpt-5"); err != nil {
		test.Fatal(err)
	}
	replacement := completion("new@example.com", "new-access", "new-refresh", time.Now().Add(time.Hour))
	replacement.AccountID = id
	replacement.AllowIdentityReplace = true
	if _, err := accounts.UpsertOAuth(replacement); err != nil {
		test.Fatal(err)
	}
	snapshot, _ := accounts.Get(id)
	if len(snapshot.RotationDays) != 0 || len(snapshot.UsageBuckets) != 0 || snapshot.QuotaRoundActive {
		test.Fatal("replacement identity inherited rotation history")
	}
}
