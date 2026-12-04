package pool

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/oauth"
)

func openTestPool(t *testing.T) *Pool {
	t.Helper()
	p, err := OpenWithClock(filepath.Join(t.TempDir(), "state.json"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func completion(email, access, refresh string, expires time.Time) oauth.Completion {
	return oauth.Completion{
		Label:    email,
		ClientID: "oaiapp_test",
		Token: oauth.TokenSet{
			AccessToken:      access,
			RefreshToken:     refresh,
			IDToken:          "id",
			Scope:            oauth.Scope,
			ExpiresAt:        expires,
			Email:            email,
			Subject:          "sub-" + email,
			Name:             email,
			ChatGPTAccountID: "chatgpt-" + email,
		},
	}
}

func addTestAccount(t *testing.T, p *Pool, email string, expires time.Time) string {
	t.Helper()
	id, err := p.UpsertOAuth(completion(email, "access-"+email, "refresh-"+email, expires))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestOpenPersistsHostIDAndState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	p, err := OpenWithClock(path, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	host := p.HostID()
	if len(host) != 36 || strings.Contains(host, "urn:uuid:") {
		t.Fatalf("host ID is not a persisted lowercase UUID: %q", host)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenWithClock(path, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if reopened.HostID() != host {
		t.Fatalf("host ID changed across reload: %q != %q", reopened.HostID(), host)
	}
}

func TestUpsertOAuthDeduplicatesAndRotatesCredentials(t *testing.T) {
	p := openTestPool(t)
	first := completion("user@example.com", "access-1", "refresh-1", time.Now().Add(time.Hour))
	firstID, err := p.UpsertOAuth(first)
	if err != nil {
		t.Fatal(err)
	}
	second := completion("user@example.com", "access-2", "refresh-2", time.Now().Add(2*time.Hour))
	second.Label = "renamed"
	secondID, err := p.UpsertOAuth(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstID != secondID {
		t.Fatalf("deduplication created a second account: %q != %q", firstID, secondID)
	}
	if len(p.List()) != 1 {
		t.Fatalf("account count = %d", len(p.List()))
	}
	account, _ := p.Get(firstID)
	if account.AccessToken != "access-2" || account.RefreshToken != "refresh-2" || account.Label != "renamed" {
		t.Fatalf("credentials/label were not updated: %+v", account)
	}
}

func TestConcurrentEnsureFreshTokenSerializesRotationAndPersists(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "refresh@example.com", time.Now().Add(-time.Minute))
	var calls atomic.Int32
	refresh := func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error) {
		calls.Add(1)
		time.Sleep(15 * time.Millisecond)
		return oauth.TokenSet{
			AccessToken:  "rotated-access",
			RefreshToken: "rotated-refresh",
			IDToken:      "rotated-id",
			Scope:        oauth.Scope,
			ExpiresAt:    time.Now().Add(time.Hour),
		}, nil
	}
	const workers = 32
	var wg sync.WaitGroup
	tokens := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tokens[i], errs[i] = p.EnsureFreshToken(context.Background(), id, 3*time.Minute, refresh)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
		if tokens[i] != "rotated-access" {
			t.Fatalf("worker %d token = %q", i, tokens[i])
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("refresh ran %d times, want exactly one serialized rotation", calls.Load())
	}
	raw, err := os.ReadFile(p.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "rotated-refresh") {
		t.Fatal("rotated refresh token was not persisted before refresh returned")
	}
}

func TestRefreshPreservesExistingIDTokenWhenOmitted(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "preserve-id@example.com", time.Now().Add(-time.Minute))
	before, _ := p.Get(id)
	refresh := func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error) {
		return oauth.TokenSet{AccessToken: "new-access", RefreshToken: "new-refresh", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	if _, err := p.EnsureFreshToken(context.Background(), id, 3*time.Minute, refresh); err != nil {
		t.Fatal(err)
	}
	after, _ := p.Get(id)
	if after.IDToken != before.IDToken || after.IDToken == "" {
		t.Fatalf("refresh erased existing ID token: before=%q after=%q", before.IDToken, after.IDToken)
	}
}

func TestConcurrentForceRefreshSameFailedTokenRunsOnce(t *testing.T) {
	p := openTestPool(t)
	id := addTestAccount(t, p, "force@example.com", time.Now().Add(time.Hour))
	account, _ := p.Get(id)
	failed := account.AccessToken
	var calls atomic.Int32
	refresh := func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return oauth.TokenSet{AccessToken: "force-access", RefreshToken: "force-refresh", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	const workers = 24
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var token string
			token, errs[i] = p.ForceRefreshToken(context.Background(), id, failed, refresh)
			if token != "force-access" && errs[i] == nil {
				errs[i] = errString("unexpected token " + token)
			}
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("force refresh ran %d times, want 1", calls.Load())
	}
}

type errString string

func (e errString) Error() string { return string(e) }
