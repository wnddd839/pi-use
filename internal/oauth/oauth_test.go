package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testJWT(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func identityJWT() string {
	return testJWT(map[string]any{
		"sub":                         "user-subject",
		"email":                       "user@example.com",
		"name":                        "Example User",
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "chatgpt-acct-1"},
	})
}

func tokenResponse(scope string) string {
	return fmt.Sprintf(`{"access_token":%q,"refresh_token":"refresh-1","id_token":%q,"token_type":"Bearer","expires_in":3600,"scope":%q}`, identityJWT(), identityJWT(), scope)
}

func TestStartAuthorizeURLContainsOfficialPKCEParameters(t *testing.T) {
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "https://api.openai.com/v1",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		HostID:       "123e4567-e89b-42d3-a456-426614174000",
	})
	session, authorizeURL, err := manager.Start("label", "", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	expected := map[string]string{
		"client_id":             DynamicClientID,
		"agent_name_hint":       "Pi",
		"ext_agent_host_id":     "urn:uuid:123e4567-e89b-42d3-a456-426614174000",
		"response_type":         "code",
		"redirect_uri":          "http://127.0.0.1:1455/auth/callback",
		"resource":              "https://api.openai.com/v1",
		"scope":                 Scope,
		"state":                 session.State,
		"nonce":                 session.Nonce,
		"code_challenge_method": "S256",
	}
	for key, want := range expected {
		if got := query.Get(key); got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
	challenge := sha256.Sum256([]byte(session.Verifier))
	if query.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatal("PKCE challenge does not match verifier")
	}
	if len(session.State) != 43 || len(session.Nonce) != 43 {
		t.Fatalf("state/nonce are not 32-byte raw base64url values: %d/%d", len(session.State), len(session.Nonce))
	}
}

func tokenServer(t *testing.T, expectedGrant string, scope string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua != UserAgent {
			t.Errorf("User-Agent = %q, want %q", ua, UserAgent)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if got := r.Form.Get("grant_type"); got != expectedGrant {
			t.Errorf("grant_type = %q, want %q", got, expectedGrant)
		}
		if r.Form.Get("resource") != "https://api.openai.com/v1" {
			t.Errorf("resource mismatch: %q", r.Form.Get("resource"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(tokenResponse(scope)))
	}))
}

func testHTTPClient(proxy string) (*http.Client, error) { return http.DefaultClient, nil }

func TestExchangeAndRefreshValidateFormsAndIdentity(t *testing.T) {
	server := tokenServer(t, "authorization_code", Scope)
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	set, err := client.Exchange(context.Background(), ExchangeRequest{
		ClientID: "oaiapp_123", Code: "code", Verifier: "verifier", RedirectURI: "http://127.0.0.1:1455/auth/callback", Resource: "https://api.openai.com/v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if set.Email != "user@example.com" || set.Subject != "user-subject" || set.ChatGPTAccountID != "chatgpt-acct-1" {
		t.Fatalf("identity claims missing: %+v", set)
	}
	if set.ExpiresAt.Before(time.Now().Add(59 * time.Minute)) {
		t.Fatalf("expires_at was not derived: %s", set.ExpiresAt)
	}

	refreshServer := tokenServer(t, "refresh_token", Scope)
	defer refreshServer.Close()
	client.TokenURL = refreshServer.URL
	set, err = client.Refresh(context.Background(), RefreshRequest{ClientID: "oaiapp_123", RefreshToken: "refresh-0", Resource: "https://api.openai.com/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if set.RefreshToken != "refresh-1" {
		t.Fatalf("rotated refresh token missing: %+v", set)
	}
}

func TestExchangeRejectsMissingDirectScope(t *testing.T) {
	server := tokenServer(t, "authorization_code", "openid profile email")
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	_, err := client.Exchange(context.Background(), ExchangeRequest{ClientID: "oaiapp", Code: "c", Verifier: "v", RedirectURI: "u", Resource: "https://api.openai.com/v1"})
	if err == nil || !strings.Contains(err.Error(), "chatgpt.tokens.use.direct") {
		t.Fatalf("expected direct-scope validation error, got %v", err)
	}
}

func TestCompleteCallbackIsSingleUseUnderConcurrency(t *testing.T) {
	server := tokenServer(t, "authorization_code", Scope)
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "https://api.openai.com/v1",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		HostID:       "123e4567-e89b-42d3-a456-426614174000",
		Tokens:       client,
	})
	session, _, err := manager.Start("label", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var completions atomic.Int32
	manager.OnComplete = func(ctx context.Context, completion Completion) (string, error) {
		completions.Add(1)
		if completion.ClientID != "oaiapp_issued" {
			t.Errorf("issued client ID mismatch: %q", completion.ClientID)
		}
		return "acct_1", nil
	}
	callback := "http://127.0.0.1:1455/auth/callback?code=code-1&state=" + url.QueryEscape(session.State) + "&client_id=oaiapp_issued"
	const workers = 12
	var wg sync.WaitGroup
	var successes atomic.Int32
	errorsCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := manager.CompleteCallbackURL(context.Background(), session.ID, callback)
			if err == nil {
				successes.Add(1)
			} else {
				errorsCh <- err
			}
		}()
	}
	wg.Wait()
	close(errorsCh)
	if successes.Load() != 1 {
		t.Fatalf("callback succeeded %d times, want exactly 1", successes.Load())
	}
	if completions.Load() != 1 {
		t.Fatalf("OnComplete ran %d times, want exactly 1", completions.Load())
	}
	status, ok := manager.Status(session.ID)
	if !ok || status.Status != SessionStatusCompleted || status.AccountID != "acct_1" {
		t.Fatalf("unexpected final status: %+v ok=%v", status, ok)
	}
	for err := range errorsCh {
		if strings.Contains(err.Error(), "token endpoint") {
			t.Fatalf("concurrent contender reached token endpoint: %v", err)
		}
	}
}

func TestRefreshAllowsOmittedIDTokenButRequiresDirectScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access-no-id","refresh_token":"refresh-rotated","token_type":"Bearer","expires_in":3600,"scope":"` + Scope + `"}`))
	}))
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	set, err := client.Refresh(context.Background(), RefreshRequest{ClientID: "oaiapp", RefreshToken: "refresh-old", Resource: "https://api.openai.com/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if set.IDToken != "" || set.AccessToken != "access-no-id" || set.RefreshToken != "refresh-rotated" {
		t.Fatalf("unexpected refresh token set: %+v", set)
	}

	server.Close()
	missingScope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access","refresh_token":"refresh","expires_in":3600,"scope":"openid profile"}`))
	}))
	defer missingScope.Close()
	client.TokenURL = missingScope.URL
	if _, err := client.Refresh(context.Background(), RefreshRequest{ClientID: "oaiapp", RefreshToken: "refresh-old", Resource: "https://api.openai.com/v1"}); err == nil || !strings.Contains(err.Error(), "chatgpt.tokens.use.direct") {
		t.Fatalf("expected refresh direct-scope validation error, got %v", err)
	}
}

func TestRefreshNonJSONErrorKeepsStatusAndStaysRetriable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<html><title>Just a moment...</title></html>`))
	}))
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	_, err := client.Refresh(context.Background(), RefreshRequest{ClientID: "oaiapp", RefreshToken: "refresh-old", Resource: "https://api.openai.com/v1"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 error, got %v", err)
	}
	if IsTerminalRefreshError(err) {
		t.Fatalf("non-JSON error must not be terminal: %v", err)
	}
}

func TestManualCallbackRejectsWrongOriginWithoutConsumingState(t *testing.T) {
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "resource",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		HostID:       "host",
	})
	session, _, err := manager.Start("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	wrong := "https://evil.example/auth/callback?code=code&state=" + url.QueryEscape(session.State) + "&client_id=oaiapp_x"
	if _, err := manager.CompleteCallbackURL(context.Background(), session.ID, wrong); err == nil || !strings.Contains(err.Error(), "must start with") {
		t.Fatalf("expected callback origin error, got %v", err)
	}
	status, _ := manager.Status(session.ID)
	if status.Status != SessionStatusPending {
		t.Fatalf("wrong-origin callback consumed session: %+v", status)
	}
}

func TestCallbackErrorMarksSessionFailed(t *testing.T) {
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "resource",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		HostID:       "host",
	})
	session, _, err := manager.Start("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	callback := "http://127.0.0.1:1455/auth/callback?error=access_denied&state=" + url.QueryEscape(session.State)
	if _, err := manager.CompleteCallbackURL(context.Background(), session.ID, callback); err == nil {
		t.Fatal("expected callback error")
	}
	status, _ := manager.Status(session.ID)
	if status.Status != SessionStatusFailed || !strings.Contains(status.Error, "access_denied") {
		t.Fatalf("callback error did not fail session: %+v", status)
	}
	if _, err := manager.CompleteCallbackURL(context.Background(), session.ID, callback); err == nil {
		t.Fatal("failed callback session must remain single-use")
	}
}

func TestCallbackPageIncludesBindWebLinkAndSessionShortcut(t *testing.T) {
	var expectedNonce string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := testJWT(map[string]any{
			"sub":   "user-cb",
			"email": "cb@example.com",
			"nonce": expectedNonce,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "access-cb",
			"refresh_token": "refresh-cb",
			"id_token":      tok,
			"expires_in":    3600,
			"scope":         Scope,
		})
	}))
	defer server.Close()

	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "https://api.openai.com/v1",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		HostID:       "123e4567-e89b-42d3-a456-426614174000",
		AdminURL:     "http://127.0.0.1:8787/admin/",
		Tokens:       client,
	})
	manager.OnComplete = func(ctx context.Context, completion Completion) (string, error) {
		return "acct_42", nil
	}
	session, _, err := manager.Start("Main", "", "")
	if err != nil {
		t.Fatal(err)
	}
	expectedNonce = session.Nonce

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:1455/auth/callback?code=code-cb&state="+url.QueryEscape(session.State)+"&client_id=oaiapp_cb", nil)
	rec := httptest.NewRecorder()
	manager.CallbackHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, needle := range []string{
		"http://127.0.0.1:8787/admin/#bind-web=acct_42",
		"https://chatgpt.com/api/auth/session",
		"https://chatgpt.com/settings/usage?tab=overview",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("callback page missing %q", needle)
		}
	}
}

func TestReconnectReusesIssuedClientIDWithoutCallbackEcho(t *testing.T) {
	server := tokenServer(t, "authorization_code", Scope)
	defer server.Close()
	client := NewHTTPTokenClient(server.URL)
	client.ClientForProxy = testHTTPClient
	manager := NewManager(ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize",
		Resource:     "https://api.openai.com/v1",
		RedirectURI:  "http://127.0.0.1:1455/auth/callback",
		AgentName:    "Pi",
		Tokens:       client,
	})
	var got Completion
	manager.OnComplete = func(ctx context.Context, completion Completion) (string, error) {
		got = completion
		return "acct_reconn", nil
	}
	session, authURL, err := manager.StartWithOptions(StartOptions{
		AccountID: "acct_reconn",
		HostID:    "11111111-2222-4333-8444-555555555555",
		ClientID:  "oaiapp_existing",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("client_id") != "oaiapp_existing" || parsed.Query().Get("ext_agent_host_id") != "urn:uuid:11111111-2222-4333-8444-555555555555" {
		t.Fatalf("unexpected reconnect authorize query: %s", parsed.RawQuery)
	}
	callback := "http://127.0.0.1:1455/auth/callback?code=code-reconn&state=" + url.QueryEscape(session.State)
	if _, err := manager.CompleteCallbackURL(t.Context(), session.ID, callback); err != nil {
		t.Fatal(err)
	}
	if got.ClientID != "oaiapp_existing" || got.HostID != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("completion lost reused client/host id: %+v", got)
	}
}
