package pool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/oauth"
	"pi-codex/internal/quota"
)

func TestRotationWriteFailureRetriesPendingGrantWithoutSecondRefresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	p, err := OpenWithClock(path, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	id := addTestAccount(t, p, "rotate-fail@example.com", time.Now().Add(-time.Minute))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	refresh := func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error) {
		calls.Add(1)
		return oauth.TokenSet{AccessToken: "rotated-access", RefreshToken: "rotated-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	if _, err := p.EnsureFreshToken(context.Background(), id, time.Minute, refresh); err == nil {
		t.Fatal("expected persistence failure")
	}
	account, _ := p.Get(id)
	if account.AccessToken == "rotated-access" || account.RefreshToken == "rotated-refresh" {
		t.Fatal("rotated credentials exposed before durable save")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	got, err := p.EnsureFreshToken(context.Background(), id, time.Minute, refresh)
	if err != nil {
		t.Fatal(err)
	}
	if got != "rotated-access" {
		t.Fatalf("token=%q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("refresher calls=%d, want 1", calls.Load())
	}
	account, _ = p.Get(id)
	if account.RefreshToken != "rotated-refresh" {
		t.Fatal("pending grant was not persisted on retry")
	}
}

func TestCredentialGenerationSurvivesDeleteAndConcurrentReimport(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "gen@example.com", time.Now().Add(time.Hour))
	account, _ := p.Get(id)
	firstGen := account.CredentialGeneration
	if err := p.Remove(id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			body := []byte(fmt.Sprintf(`[{"id":%q,"email":"gen@example.com","accessToken":"imported-access-%d","refreshToken":"imported-refresh-%d","clientId":"oaiapp_test","tokenExpiresAt":%q}]`, id, i, i, time.Now().Add(time.Hour).Format(time.RFC3339Nano)))
			_, err := p.ImportAccounts(body)
			done <- err
		}(i)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	reimported, ok := p.Get(id)
	if !ok {
		t.Fatal("account was not reimported")
	}
	if reimported.CredentialGeneration <= firstGen {
		t.Fatalf("generation reused/regressed: first=%d now=%d", firstGen, reimported.CredentialGeneration)
	}
	before := reimported.CredentialGeneration
	label := "metadata-only"
	if err := p.Patch(id, PatchFields{Label: &label}); err != nil {
		t.Fatal(err)
	}
	reimported, _ = p.Get(id)
	if reimported.CredentialGeneration != before {
		t.Fatal("metadata-only patch bumped credential generation")
	}
}

func TestHealthyQuotaNeverClearsUpstreamCooldownGate(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "slots@example.com", time.Now().Add(time.Hour))
	upstreamUntil := time.Now().Add(30 * time.Minute).UTC()
	if err := p.SetCooldown(id, "upstream", upstreamUntil, "upstream 429"); err != nil {
		t.Fatal(err)
	}
	if err := p.UpdateQuota(id, quota.Snapshot{Allowed: true, FetchedAt: time.Now(), PrimaryWindow: &quota.RateWindow{UsedPercent: 1}}); err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(id)
	if !account.UpstreamCooldownUntil.Equal(upstreamUntil) || account.QuotaCooldownUntil != (time.Time{}) {
		t.Fatalf("wrong independent slots: upstream=%v quota=%v", account.UpstreamCooldownUntil, account.QuotaCooldownUntil)
	}
	if !effectiveCooldownUntil(&account.Account).Equal(upstreamUntil) {
		t.Fatal("effective cooldown is not upstream max")
	}
}

func TestCallerCancelDoesNotCancelInFlightRefresh(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "cancel-refresh@example.com", time.Now().Add(-time.Minute))
	started := make(chan struct{})
	release := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	refresh := func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error) {
		close(started)
		cancel()
		<-release
		return oauth.TokenSet{AccessToken: "survived-access", RefreshToken: "survived-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	result := make(chan error, 1)
	go func() { _, err := p.EnsureFreshToken(ctx, id, time.Minute, refresh); result <- err }()
	<-started
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	account, _ := p.Get(id)
	if account.AccessToken != "survived-access" {
		t.Fatal("in-flight refresh was canceled with caller")
	}
}
