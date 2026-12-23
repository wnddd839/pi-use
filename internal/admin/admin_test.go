package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

type fakeTokenClient struct {
	exchanges atomic.Int32
}

func (f *fakeTokenClient) Exchange(ctx context.Context, req oauth.ExchangeRequest) (oauth.TokenSet, error) {
	f.exchanges.Add(1)
	return oauth.TokenSet{
		AccessToken: "oauth-access", RefreshToken: "oauth-refresh", IDToken: "oauth-id", Scope: oauth.Scope,
		ExpiresAt: time.Now().Add(time.Hour), Email: "oauth@example.com", Subject: "sub-oauth", Name: "OAuth User", ChatGPTAccountID: "chatgpt-oauth",
	}, nil
}

func (f *fakeTokenClient) Refresh(ctx context.Context, req oauth.RefreshRequest) (oauth.TokenSet, error) {
	return oauth.TokenSet{}, nil
}

type adminHarness struct {
	handler *Handler
	pool    *pool.Pool
	oauth   *oauth.Manager
	tokens  *fakeTokenClient
}

func newAdminHarness(t *testing.T) adminHarness {
	t.Helper()
	accountPool, err := pool.OpenWithClock(t.TempDir()+"/state.json", time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accountPool.Close() })
	tokens := &fakeTokenClient{}
	manager := oauth.NewManager(oauth.ManagerConfig{
		AuthorizeURL: "https://auth.test/authorize", Resource: "resource", RedirectURI: "http://127.0.0.1:1455/auth/callback",
		AgentName: "Pi", HostID: accountPool.HostID(), Tokens: tokens,
	})
	manager.OnComplete = func(ctx context.Context, completion oauth.Completion) (string, error) {
		return accountPool.UpsertOAuth(completion)
	}
	upstreamClient := upstream.NewClient("http://127.0.0.1:1")
	refresh := func(ctx context.Context, account pool.AccountSnapshot) (oauth.TokenSet, error) {
		return tokens.Refresh(ctx, oauth.RefreshRequest{})
	}
	gatewayService := gateway.NewService(accountPool, upstreamClient, refresh, 1, time.Minute)
	handler := &Handler{
		Pool: accountPool, OAuth: manager, Quota: quota.NewClient("http://127.0.0.1:1"), Gateway: gatewayService,
		AdminPassword: "admin-secret", ConfigInfo: map[string]any{"test": true}, MaxBodyBytes: 1 << 20,
		CallbackListening: func() bool { return true },
	}
	return adminHarness{handler: handler, pool: accountPool, oauth: manager, tokens: tokens}
}

func adminRequest(h *Handler, method, path, body string, authenticated bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if authenticated {
		req.Header.Set("Authorization", "Bearer admin-secret")
	}
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, req)
	return recorder
}

func TestRecoveryModelSettings(test *testing.T) {
	harness := newAdminHarness(test)
	const path = "/admin/api/recovery-model"
	update := func(body string, authenticated bool, expected int) {
		test.Helper()
		response := adminRequest(harness.handler, http.MethodPut, path, body, authenticated)
		if response.Code != expected {
			test.Fatalf("status=%d, body=%s", response.Code, response.Body.String())
		}
	}
	update(`{"model":"custom"}`, false, http.StatusUnauthorized)
	update(`{"model":"  custom/fast:1  "}`, true, http.StatusOK)
	for _, invalid := range []string{`{}`, `{"model":null}`, `{"model":"bad\nmodel"}`, `{"model":"` + strings.Repeat("a", 129) + `"}`} {
		update(invalid, true, http.StatusBadRequest)
	}
	overview := adminRequest(harness.handler, http.MethodGet, "/admin/api/overview", "", true)
	if !strings.Contains(overview.Body.String(), `"recoveryModel":"custom/fast:1"`) || harness.pool.ProbeModel("original") != "custom/fast:1" {
		test.Fatalf("missing recovery override: %s", overview.Body.String())
	}
	update(`{"model":""}`, true, http.StatusOK)
	for trigger, want := range map[string]string{"": "gpt-5.4", "gpt-5.4-mini": "gpt-5.4", "original": "original"} {
		if got := harness.pool.ProbeModel(trigger); got != want {
			test.Fatalf("trigger=%q, got=%q, want=%q", trigger, got, want)
		}
	}
}

func TestAdminAuthRequiredAndAccountsAreSanitized(t *testing.T) {
	h := newAdminHarness(t)
	if got := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts", "", false).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", got)
	}
	if got := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts", "", true).Code; got != http.StatusOK {
		t.Fatalf("authenticated status = %d", got)
	}
	overview := adminRequest(h.handler, http.MethodGet, "/admin/api/overview", "", true)
	if overview.Code != http.StatusOK || !strings.Contains(overview.Body.String(), `"stats"`) {
		t.Fatalf("overview missing global stats: %d %s", overview.Code, overview.Body.String())
	}
	id, err := h.pool.UpsertOAuth(oauth.Completion{Label: "secret account", ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "raw-access-secret", RefreshToken: "raw-refresh-secret", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour), Email: "secret@example.com", Subject: "sub-secret",
	}})
	if err != nil {
		t.Fatal(err)
	}
	proxy := "socks5h://user:proxy-secret@example.com:1080"
	if err := h.pool.Patch(id, pool.PatchFields{Proxy: &proxy}); err != nil {
		t.Fatal(err)
	}
	response := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts", "", true)
	body := response.Body.String()
	for _, secret := range []string{"raw-access-secret", "raw-refresh-secret", "proxy-secret"} {
		if strings.Contains(body, secret) {
			t.Fatalf("admin account list leaked %q:\n%s", secret, body)
		}
	}
	if !strings.Contains(body, "hasAccessToken") || !strings.Contains(body, "user:***@example.com") {
		t.Fatalf("sanitized fields missing:\n%s", body)
	}
}

func TestPatchAcceptsSessionJSONAndNeverReturnsRawWebToken(t *testing.T) {
	h := newAdminHarness(t)
	id, err := h.pool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "access", RefreshToken: "refresh", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour), Email: "patch@example.com", Subject: "sub-patch",
	}})
	if err != nil {
		t.Fatal(err)
	}
	sessionJSON := `{"accessToken":"web.jwt.secret","account":{"id":"web-acct"},"user":{"id":"user","email":"patch@example.com"}}`
	patchBody, _ := json.Marshal(map[string]any{"label": "patched", "webSessionToken": sessionJSON})
	response := adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+id, string(patchBody), true)
	if response.Code != http.StatusOK {
		t.Fatalf("patch status = %d body=%s", response.Code, response.Body.String())
	}
	account, _ := h.pool.Get(id)
	if account.Label != "patched" || account.WebSessionToken != "web.jwt.secret" || account.WebAccountID != "web-acct" {
		t.Fatalf("web token patch incorrect: %+v", account)
	}
	if strings.Contains(response.Body.String(), "web.jwt.secret") {
		t.Fatalf("patch response leaked raw web token: %s", response.Body.String())
	}
}

func TestOAuthAdminFlowCompletesAndPersistsAccount(t *testing.T) {
	h := newAdminHarness(t)
	start := adminRequest(h.handler, http.MethodPost, "/admin/api/oauth/start", `{"label":"oauth account"}`, true)
	if start.Code != http.StatusOK {
		t.Fatalf("start status=%d body=%s", start.Code, start.Body.String())
	}
	var startBody map[string]any
	if err := json.Unmarshal(start.Body.Bytes(), &startBody); err != nil {
		t.Fatal(err)
	}
	if startBody["callbackListening"] != true || startBody["sessionId"] == "" || !strings.Contains(startBody["authorizeUrl"].(string), "client_id=dynamic_agent_client") {
		t.Fatalf("unexpected start response: %+v", startBody)
	}
	parsed, err := urlParse(startBody["authorizeUrl"].(string))
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	callback := "http://127.0.0.1:1455/auth/callback?code=code-1&state=" + state + "&client_id=oaiapp_issued"
	completeBody, _ := json.Marshal(map[string]any{"sessionId": startBody["sessionId"], "callbackUrl": callback})
	complete := adminRequest(h.handler, http.MethodPost, "/admin/api/oauth/complete", string(completeBody), true)
	if complete.Code != http.StatusOK {
		t.Fatalf("complete status=%d body=%s", complete.Code, complete.Body.String())
	}
	if h.tokens.exchanges.Load() != 1 {
		t.Fatalf("token exchange count = %d", h.tokens.exchanges.Load())
	}
	accounts := h.pool.List()
	if len(accounts) != 1 || accounts[0].Email != "oauth@example.com" || accounts[0].ClientID != "oaiapp_issued" {
		t.Fatalf("OAuth account not persisted correctly: %+v", accounts)
	}
	status := adminRequest(h.handler, http.MethodGet, "/admin/api/oauth/status?id="+startBody["sessionId"].(string), "", true)
	if !strings.Contains(status.Body.String(), "completed") {
		t.Fatalf("status did not complete: %s", status.Body.String())
	}
}

// urlParse is a tiny indirection to keep the test imports focused.
func urlParse(raw string) (u *url.URL, err error) { return url.Parse(raw) }

func TestQuotaRefreshEndpointUpdatesPool(t *testing.T) {
	h := newAdminHarness(t)
	usageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer web.jwt.secret" {
			t.Errorf("missing web bearer token")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"pro","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":20,"reset_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}},"credits":{"has_credits":true}}`))
	}))
	defer usageServer.Close()
	h.handler.Quota.UsageURL = usageServer.URL
	h.handler.Quota.ClientForProxy = func(proxy string) (*http.Client, error) { return http.DefaultClient, nil }
	id, err := h.pool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "access", RefreshToken: "refresh", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour), Email: "quota@example.com", Subject: "sub-quota",
	}})
	if err != nil {
		t.Fatal(err)
	}
	token := "web.jwt.secret"
	accountID := "web-acct"
	if err := h.pool.Patch(id, pool.PatchFields{WebSessionToken: &token, WebAccountID: &accountID}); err != nil {
		t.Fatal(err)
	}
	response := adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/"+id+"/quota", `{}`, true)
	if response.Code != http.StatusOK {
		t.Fatalf("quota status=%d body=%s", response.Code, response.Body.String())
	}
	account, _ := h.pool.Get(id)
	if account.Quota == nil || account.Quota.PlanType != "pro" || account.Quota.RemainingPercent != 80 {
		t.Fatalf("quota snapshot incorrect: %+v", account.Quota)
	}
}

func TestExportsRequireAuthAndOnlyFullContainsSecrets(t *testing.T) {
	h := newAdminHarness(t)
	_, err := h.pool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "export-access-secret", RefreshToken: "export-refresh-secret", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour), Email: "export@example.com", Subject: "sub-export",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if response := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=true", "", false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated full export status=%d", response.Code)
	}
	sanitized := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export", "", true)
	if strings.Contains(sanitized.Body.String(), "export-refresh-secret") {
		t.Fatal("sanitized export leaked refresh token")
	}
	full := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=true", "", true)
	if full.Code != http.StatusOK || full.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verified full export status/cache=%d %q", full.Code, full.Header().Get("Cache-Control"))
	}
	if !strings.Contains(full.Body.String(), "export-refresh-secret") {
		t.Fatal("full backup did not contain refresh token")
	}
	h.handler.AdminPassword = ""
	if response := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=1", "", true); response.Code != http.StatusForbidden {
		t.Fatalf("full export without configured password status=%d, want 403", response.Code)
	}
}
