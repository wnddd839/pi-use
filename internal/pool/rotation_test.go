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
	if len(snapshot.RotationDays) != 0 || snapshot.QuotaRoundActive {
		test.Fatal("replacement identity inherited rotation history")
	}
}
