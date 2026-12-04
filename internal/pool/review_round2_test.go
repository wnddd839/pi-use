package pool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/oauth"
)

func TestClosePersistsPendingRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	p, err := OpenWithClock(path, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	id := addTestAccount(t, p, "close-pending@example.com", time.Now().Add(-time.Minute))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	refresh := func(context.Context, AccountSnapshot) (oauth.TokenSet, error) {
		return oauth.TokenSet{AccessToken: "close-rotated-access", RefreshToken: "close-rotated-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	if _, err := p.EnsureFreshToken(context.Background(), id, time.Minute, refresh); err == nil {
		t.Fatal("expected initial rotation persistence failure")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "close-rotated-access") || !strings.Contains(string(raw), "close-rotated-refresh") {
		t.Fatalf("Close did not persist pending rotation: %s", raw)
	}
}

func TestBlockingRefreshDoesNotOverwriteConcurrentCredentialImport(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "race-import@example.com", time.Now().Add(-time.Minute))
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	refresh := func(context.Context, AccountSnapshot) (oauth.TokenSet, error) {
		calls.Add(1)
		close(started)
		<-release
		return oauth.TokenSet{AccessToken: "stale-rotated-access", RefreshToken: "stale-rotated-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	refreshDone := make(chan error, 1)
	go func() {
		_, err := p.EnsureFreshToken(context.Background(), id, time.Minute, refresh)
		refreshDone <- err
	}()
	<-started
	importDone := make(chan error, 1)
	go func() {
		body := []byte(fmt.Sprintf(`[{"id":%q,"email":"race-import@example.com","accessToken":"imported-new-access","refreshToken":"imported-new-refresh","clientId":"oaiapp_test","tokenExpiresAt":%q}]`, id, time.Now().Add(time.Hour).Format(time.RFC3339Nano)))
		_, err := p.ImportAccounts(body)
		importDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	if err := <-refreshDone; err != nil {
		t.Fatal(err)
	}
	if err := <-importDone; err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(id)
	if account.AccessToken != "imported-new-access" || account.RefreshToken != "imported-new-refresh" {
		t.Fatalf("stale rotation overwrote imported credentials: %+v", account)
	}
	if calls.Load() != 1 {
		t.Fatalf("refresher calls=%d", calls.Load())
	}
}

func TestBlockingRefreshDoesNotOverwriteDeleteReimport(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "race-delete@example.com", time.Now().Add(-time.Minute))
	started := make(chan struct{})
	release := make(chan struct{})
	refresh := func(context.Context, AccountSnapshot) (oauth.TokenSet, error) {
		close(started)
		<-release
		return oauth.TokenSet{AccessToken: "stale-delete-rotation", RefreshToken: "stale-delete-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	refreshDone := make(chan error, 1)
	go func() {
		_, err := p.EnsureFreshToken(context.Background(), id, time.Minute, refresh)
		refreshDone <- err
	}()
	<-started
	mutationDone := make(chan error, 1)
	go func() {
		if err := p.Remove(id); err != nil {
			mutationDone <- err
			return
		}
		body := []byte(fmt.Sprintf(`[{"id":%q,"email":"race-delete@example.com","accessToken":"reimported-access","refreshToken":"reimported-refresh","clientId":"oaiapp_test","tokenExpiresAt":%q}]`, id, time.Now().Add(time.Hour).Format(time.RFC3339Nano)))
		_, err := p.ImportAccounts(body)
		mutationDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	if err := <-refreshDone; err != nil {
		t.Fatal(err)
	}
	if err := <-mutationDone; err != nil {
		t.Fatal(err)
	}
	account, ok := p.Get(id)
	if !ok {
		t.Fatal("reimported account missing")
	}
	if account.AccessToken != "reimported-access" || account.RefreshToken != "reimported-refresh" {
		t.Fatalf("delete/reimport lost to stale rotation: %+v", account)
	}
}

func TestIdentityReplacementClearsQuotaCooldownSlot(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "identity-old@example.com", time.Now().Add(time.Hour))
	if err := p.SetCooldown(id, "quota", time.Now().Add(20*time.Minute), "old identity quota"); err != nil {
		t.Fatal(err)
	}
	replacement := completion("identity-new@example.com", "new-access", "new-refresh", time.Now().Add(time.Hour))
	replacement.AccountID = id
	replacement.AllowIdentityReplace = true
	if _, err := p.UpsertOAuth(replacement); err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(id)
	if !account.QuotaCooldownUntil.IsZero() || account.QuotaCooldownReason != "" {
		t.Fatalf("identity replacement retained quota cooldown: %+v", account)
	}
	if account.CooldownSource == "quota" {
		t.Fatalf("legacy cooldown still references quota slot: %+v", account)
	}
}

func TestFullSessionPinsUseBoundedEvictionBeforePeriodicSweep(t *testing.T) {
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	id := addTestAccount(t, p, "pins@example.com", base.Add(time.Hour))
	p.mu.Lock()
	for i := 0; i < maxSessionPins; i++ {
		key := fmt.Sprintf("expired-%05d", i)
		p.sessions[key] = SessionPin{AccountID: id, ExpiresAt: base.Add(-time.Minute)}
	}
	p.lastSweep = now
	p.mu.Unlock()
	if _, err := p.Acquire("new-pin"); err != nil {
		t.Fatal(err)
	}
	p.mu.RLock()
	_, expiredStillPresent := p.sessions["expired-00001"]
	count := len(p.sessions)
	p.mu.RUnlock()
	if count != maxSessionPins || !expiredStillPresent {
		t.Fatalf("capped insert performed an unbounded sweep: count=%d expiredPresent=%v", count, expiredStillPresent)
	}
	now = base.Add(sessionPinSweepInterval + time.Second)
	if _, err := p.Acquire("after-sweep"); err != nil {
		t.Fatal(err)
	}
	p.mu.RLock()
	_, expiredStillPresent = p.sessions["expired-00001"]
	p.mu.RUnlock()
	if expiredStillPresent {
		t.Fatal("periodic sweep did not remove expired pins")
	}
}
