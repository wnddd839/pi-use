package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

func TestPatchAccountWithFetchQuotaReturnsSplitWindowsAndExpiry(t *testing.T) {
	h := newAdminHarness(t)
	accountID := addPhase2Account(t, h, "webquota@example.com")

	reset5h := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Second)
	reset7d := time.Now().Add(96 * time.Hour).UTC().Truncate(time.Second)

	var seenReferer, seenOrigin, seenAuth, seenAcct, seenOriginator string
	usageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenReferer = r.Header.Get("Referer")
		seenOrigin = r.Header.Get("Origin")
		seenAuth = r.Header.Get("Authorization")
		seenAcct = r.Header.Get("ChatGPT-Account-Id")
		seenOriginator = r.Header.Get("originator")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type":  "plus",
			"email":      "webquota@example.com",
			"account_id": "acct-web-99",
			"rate_limit": map[string]any{
				"allowed":       true,
				"limit_reached": false,
				"primary_window": map[string]any{
					"used_percent":         22,
					"limit_window_seconds": 18000,
					"reset_after_seconds":  10800,
					"reset_at":             reset5h.Format(time.RFC3339),
				},
				"secondary_window": map[string]any{
					"used_percent":         41,
					"limit_window_seconds": 604800,
					"reset_after_seconds":  345600,
					"reset_at":             reset7d.Format(time.RFC3339),
				},
			},
			"credits": map[string]any{"has_credits": false},
		})
	}))
	defer usageServer.Close()

	qClient := quota.NewClient(usageServer.URL)
	qClient.ClientForProxy = func(proxy string) (*http.Client, error) { return http.DefaultClient, nil }
	h.handler.Quota = qClient

	// JWT payload: {"exp":1900000000}
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDB9.sig_web"
	sessionJSON := `{"accessToken":"` + jwt + `","account":{"id":"acct-web-99"}}`
	body, _ := json.Marshal(map[string]any{
		"webSessionToken": sessionJSON,
		"fetchQuota":      true,
	})
	res := adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+accountID, string(body), true)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}

	if seenReferer != "https://chatgpt.com/settings/usage" || seenOrigin != "https://chatgpt.com" {
		t.Fatalf("expected browser headers, got referer=%q origin=%q", seenReferer, seenOrigin)
	}
	if seenAuth != "Bearer "+jwt || seenAcct != "acct-web-99" {
		t.Fatalf("unexpected auth/account headers: auth=%q acct=%q", seenAuth, seenAcct)
	}
	if seenOriginator != "" {
		t.Fatalf("must not send codex originator header, got %q", seenOriginator)
	}

	var out struct {
		Account    pool.PublicAccount `json:"account"`
		QuotaError string             `json:"quotaError"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.QuotaError != "" {
		t.Fatalf("unexpected quotaError: %q", out.QuotaError)
	}
	if !out.Account.HasWebSessionToken || out.Account.WebTokenExpiresAt.Unix() != 1900000000 {
		t.Fatalf("web token metadata missing: %+v", out.Account)
	}
	if out.Account.Quota == nil || out.Account.Quota.PrimaryWindow == nil || out.Account.Quota.SecondaryWindow == nil {
		t.Fatalf("expected separate 5h and 7d windows in quota snapshot: %+v", out.Account.Quota)
	}
	if out.Account.Quota.PrimaryWindow.LimitWindowSeconds != 18000 || out.Account.Quota.PrimaryWindow.UsedPercent != 22 {
		t.Fatalf("unexpected 5h window: %+v", out.Account.Quota.PrimaryWindow)
	}
	if out.Account.Quota.SecondaryWindow.LimitWindowSeconds != 604800 || out.Account.Quota.SecondaryWindow.UsedPercent != 41 {
		t.Fatalf("unexpected 7d window: %+v", out.Account.Quota.SecondaryWindow)
	}
}

func TestVerifiedCookieBindingRequiresRenewalAndMatchingAccount(t *testing.T) {
	h := newAdminHarness(t)
	id := addPhase2Account(t, h, "owner@example.com")
	old := "existing"
	if err := h.pool.Patch(id, pool.PatchFields{WebSessionCookie: &old}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session" {
			cookie, err := r.Cookie("__Secure-next-auth.session-token")
			if err != nil || cookie.Value == "expired" {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"accessToken": cookie.Value, "sessionToken": "rotated"})
			return
		}
		email := "owner@example.com"
		if r.Header.Get("Authorization") == "Bearer other" {
			email = "other@example.com"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"email": email, "rate_limit": map[string]bool{"allowed": true, "limit_reached": false}})
	}))
	defer server.Close()
	h.handler.Quota = quota.NewClient(server.URL + "/usage")
	h.handler.Quota.SessionURL = server.URL + "/session"
	for _, cookie := range []string{"expired", "other", "owner"} {
		session, _ := json.Marshal(map[string]string{"accessToken": "valid", "sessionToken": cookie})
		body, _ := json.Marshal(map[string]any{"webSessionToken": string(session), "fetchQuota": true, "verifyWebCookie": true})
		res := adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+id, string(body), true)
		var result struct {
			Saved *bool `json:"webBindingSaved"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &result); err != nil || result.Saved == nil || *result.Saved != (cookie == "owner") {
			t.Fatalf("unexpected verification result for %s: %s", cookie, res.Body.String())
		}
		account, _ := h.pool.Get(id)
		if cookie == "owner" {
			if account.WebSessionCookie != "rotated" || account.WebSessionToken != "owner" || account.Quota == nil {
				t.Fatal("verified renewal was not saved")
			}
		} else if account.WebSessionCookie != old || account.Quota != nil {
			t.Fatal("failed renewal or mismatched account replaced the previous binding")
		}
	}
}

func TestTemporarySessionBindingWithoutUsageEmail(test *testing.T) {
	harness := newAdminHarness(test)
	accountID, err := harness.pool.UpsertOAuth(oauth.Completion{ClientID: "test", Token: oauth.TokenSet{
		Email: "owner@example.com", ChatGPTAccountID: "owner", AccessToken: "original", RefreshToken: "refresh", ExpiresAt: time.Now().Add(time.Hour),
	}})
	if err != nil {
		test.Fatal(err)
	}
	if err := harness.pool.Patch(accountID, pool.PatchFields{WebSessionCookie: new("previous")}); err != nil {
		test.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		usage := map[string]any{"rate_limit": map[string]bool{"allowed": true, "limit_reached": false}}
		switch request.Header.Get("Authorization") {
		case "Bearer matching-id":
			usage["account_id"] = "owner"
		case "Bearer other-id":
			usage["account_id"] = "other"
		}
		_ = json.NewEncoder(writer).Encode(usage)
	}))
	test.Cleanup(server.Close)
	harness.handler.Quota = quota.NewClient(server.URL)
	for _, sample := range []struct {
		token, email string
		save         bool
	}{
		{"matching-id", "other@example.com", false},
		{"missing-id", "", false},
		{"other-id", "", false},
		{"other-id", "owner@example.com", false},
		{"matching-id", "", true},
		{"missing-id", "OWNER@example.com", true},
	} {
		session, _ := json.Marshal(map[string]any{"accessToken": sample.token, "user": map[string]string{"email": sample.email}})
		body, _ := json.Marshal(map[string]any{"webSessionToken": string(session), "fetchQuota": true})
		response := adminRequest(harness.handler, http.MethodPatch, "/admin/api/accounts/"+accountID, string(body), true)
		var result struct {
			WebBindingSaved bool
			QuotaError      string
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusOK {
			test.Fatalf("unexpected binding response: %s", response.Body.String())
		}
		account, _ := harness.pool.Get(accountID)
		if sample.save {
			if !result.WebBindingSaved || account.WebSessionToken != sample.token || account.Quota == nil {
				test.Errorf("matching session was rejected: %s", sample.token)
			}
		} else if result.WebBindingSaved || result.QuotaError == "" || account.WebSessionCookie != "previous" || account.Quota != nil {
			test.Errorf("unverified temporary session replaced existing binding: %s", sample.token)
		}
	}
}

func TestConcurrentQuotaRefreshReusesRenewedWebToken(t *testing.T) {
	h := newAdminHarness(t)
	id := addPhase2Account(t, h, "concurrent-webquota@example.com")
	started := make(chan struct{})
	allowRenewal := make(chan struct{})
	release := sync.OnceFunc(func() { close(allowRenewal) })
	defer release()
	var renewals atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session" {
			if renewals.Add(1) == 1 {
				close(started)
				select {
				case <-allowRenewal:
				case <-r.Context().Done():
					return
				}
			}
			_, _ = w.Write([]byte(`{"accessToken":"new-web-token","sessionToken":"rotated-cookie"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer new-web-token" {
			t.Error("usage request did not use the renewed Web token")
		}
		_, _ = w.Write([]byte(`{"plan_type":"plus","rate_limit":{"allowed":true,"limit_reached":false}}`))
	}))
	t.Cleanup(srv.Close)
	h.handler.Quota = quota.NewClient(srv.URL + "/usage")
	h.handler.Quota.SessionURL = srv.URL + "/session"
	res := adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+id,
		`{"webSessionToken":"__Secure-next-auth.session-token=original-cookie"}`, true)
	if res.Code != http.StatusOK {
		t.Fatalf("bind status=%d body=%s", res.Code, res.Body.String())
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first := make(chan error, 1)
	go func() { first <- h.handler.refreshQuotaForAccount(ctx, id) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first renewal did not start")
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancelWait()
	if err := h.handler.refreshQuotaForAccount(waitCtx, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second refresh did not wait for the active renewal: %v", err)
	}
	release()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := h.handler.refreshQuotaForAccount(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got := renewals.Load(); got != 1 {
		t.Fatalf("renewal requests = %d, want 1", got)
	}
}

func TestAdminModelsEndpointRequiresAuthAndProxiesModels(t *testing.T) {
	h := newAdminHarness(t)
	_ = addPhase2Account(t, h, "models@example.com")

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-5.4","object":"model"}]}`))
	}))
	defer upstreamSrv.Close()

	uClient := upstream.NewClient(upstreamSrv.URL + "/v1")
	h.handler.Gateway = gateway.NewService(h.pool, uClient, nil, 1, time.Minute)

	unauth := adminRequest(h.handler, http.MethodGet, "/admin/api/models", "", false)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated models status=%d want=401", unauth.Code)
	}
	okRes := adminRequest(h.handler, http.MethodGet, "/admin/api/models", "", true)
	if okRes.Code != http.StatusOK || !strings.Contains(okRes.Body.String(), `"gpt-5.4"`) {
		t.Fatalf("models response status=%d body=%s", okRes.Code, okRes.Body.String())
	}
}

func TestDashboardSplitWindowsAndNoCodexOAuth(t *testing.T) {
	html := string(indexHTML)
	for _, want := range []string{
		`id="poolAvg5h"`, `id="poolAvg7d"`,
		`extractQuotaWindows`, `5 小时限额`, `7 天限额`,
		`id="webBindPane"`, `id="bindWebInput"`, `id="webTokenBookmarklet"`,
		`https://chatgpt.com/settings/usage?tab=overview`,
		`https://chatgpt.com/api/auth/session`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing %q", want)
		}
	}
	for _, forbidden := range []string{
		`app_EMoamEEZ73f0CkXaXp7hrann`,
		`codex_cli_rs`,
		`/oauth/skip-quota`,
		`quota_pending`,
		`hasQuotaCredentials`,
	} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("dashboard must not contain Codex OAuth artifact %q", forbidden)
		}
	}
}

func TestDashboardMoreMenuDoesNotSwallowActionsAndClientLayoutIsBalanced(t *testing.T) {
	html := string(indexHTML)
	if strings.Contains(html, `<div class="more-menu" onclick="event.stopPropagation()">`) {
		t.Fatal("more-menu must not call event.stopPropagation() inline")
	}
	for _, want := range []string{
		`class="client-row-top"`,
		`class="client-row-bottom"`,
		`class="subkey-form-box"`,
		`class="subkey-order-list"`,
		`data-action="toggle"`,
		`onclick="handleAccountBtn(event,this)"`,
		`function isLocalAdminHost()`,
		`id="manualCallbackCard"`,
		`id="oauthModalError"`,
		`id="drawerError"`,
		`id="btnSaveWebTokenOnly"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing expected UI structure %q", want)
		}
	}
}

func TestManualOAuthCompleteWorksWithoutSessionIDUsingStateLookup(t *testing.T) {
	h := newAdminHarness(t)
	startRes := adminRequest(h.handler, http.MethodPost, "/admin/api/oauth/start", `{"label":"Remote Server Account"}`, true)
	if startRes.Code != http.StatusOK {
		t.Fatalf("start status=%d body=%s", startRes.Code, startRes.Body.String())
	}
	var startOut struct {
		SessionID    string `json:"sessionId"`
		AuthorizeURL string `json:"authorizeUrl"`
	}
	if err := json.Unmarshal(startRes.Body.Bytes(), &startOut); err != nil {
		t.Fatal(err)
	}
	idx := strings.Index(startOut.AuthorizeURL, "state=")
	if idx < 0 {
		t.Fatalf("authorizeUrl missing state: %q", startOut.AuthorizeURL)
	}
	stateVal := startOut.AuthorizeURL[idx+len("state="):]
	if amp := strings.IndexByte(stateVal, '&'); amp >= 0 {
		stateVal = stateVal[:amp]
	}

	callbackURL := "http://127.0.0.1:1455/auth/callback?code=code-remote&state=" + stateVal + "&client_id=oaiapp_remote"
	body, _ := json.Marshal(map[string]any{
		"sessionId":   "",
		"callbackUrl": callbackURL,
	})
	completeRes := adminRequest(h.handler, http.MethodPost, "/admin/api/oauth/complete", string(body), true)
	if completeRes.Code != http.StatusOK {
		t.Fatalf("complete status=%d body=%s", completeRes.Code, completeRes.Body.String())
	}
	var completeOut struct {
		Status    string `json:"status"`
		AccountID string `json:"accountId"`
	}
	if err := json.Unmarshal(completeRes.Body.Bytes(), &completeOut); err != nil {
		t.Fatal(err)
	}
	if completeOut.Status != "completed" || completeOut.AccountID == "" {
		t.Fatalf("unexpected complete output: %+v", completeOut)
	}
}

func TestSingleAccountExportTokensAndBackup(t *testing.T) {
	h := newAdminHarness(t)
	a1 := addPhase2Account(t, h, "one@example.com")
	a2 := addPhase2Account(t, h, "two@example.com")
	_ = a2

	// Single-account login-state token file export
	tokRes := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/tokens?id="+a1, "", true)
	if tokRes.Code != http.StatusOK {
		t.Fatalf("single token export status=%d body=%s", tokRes.Code, tokRes.Body.String())
	}
	if cd := tokRes.Header().Get("Content-Disposition"); !strings.Contains(cd, "pi-codex-token-") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	var tokPayload struct {
		Format   string           `json:"format"`
		Version  int              `json:"version"`
		Accounts []map[string]any `json:"accounts"`
	}
	if err := json.Unmarshal(tokRes.Body.Bytes(), &tokPayload); err != nil {
		t.Fatal(err)
	}
	if tokPayload.Format != "pi-codex-tokens" || tokPayload.Version != 1 || len(tokPayload.Accounts) != 1 || tokPayload.Accounts[0]["id"] != a1 {
		t.Fatalf("expected exactly account %s, got %+v", a1, tokPayload)
	}

	// Single-account sanitized export
	sanRes := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=false&id="+a1, "", true)
	if sanRes.Code != http.StatusOK {
		t.Fatalf("single sanitized export status=%d body=%s", sanRes.Code, sanRes.Body.String())
	}
	var sanPayload struct {
		Accounts []pool.PublicAccount `json:"accounts"`
	}
	if err := json.Unmarshal(sanRes.Body.Bytes(), &sanPayload); err != nil {
		t.Fatal(err)
	}
	if len(sanPayload.Accounts) != 1 || sanPayload.Accounts[0].ID != a1 {
		t.Fatalf("expected 1 sanitized account %s, got %+v", a1, sanPayload.Accounts)
	}

	// Single-account full backup export
	fullRes := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=true&id="+a1, "", true)
	if fullRes.Code != http.StatusOK {
		t.Fatalf("single full export status=%d body=%s", fullRes.Code, fullRes.Body.String())
	}
	var fullPayload struct {
		Accounts []map[string]any `json:"accounts"`
	}
	if err := json.Unmarshal(fullRes.Body.Bytes(), &fullPayload); err != nil {
		t.Fatal(err)
	}
	if len(fullPayload.Accounts) != 1 || fullPayload.Accounts[0]["id"] != a1 {
		t.Fatalf("expected 1 full account %s, got %+v", a1, fullPayload.Accounts)
	}

	// Missing account ID returns 404
	missingTok := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/tokens?id=does-not-exist", "", true)
	if missingTok.Code != http.StatusNotFound {
		t.Fatalf("missing token export status=%d want=404", missingTok.Code)
	}
	missingExp := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts/export?full=false&id=does-not-exist", "", true)
	if missingExp.Code != http.StatusNotFound {
		t.Fatalf("missing backup export status=%d want=404", missingExp.Code)
	}
}

func TestClearCooldownEndpointAndManualQuotaCalibration(t *testing.T) {
	h := newAdminHarness(t)
	id := addPhase2Account(t, h, "calibrate@example.com")
	if err := h.pool.Patch(id, pool.PatchFields{WebSessionToken: new("web-tok")}); err != nil {
		t.Fatal(err)
	}

	reset7d := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	var exhausted atomic.Bool
	exhausted.Store(true)
	usageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if exhausted.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"plan_type": "plus",
				"email":     "calibrate@example.com",
				"rate_limit": map[string]any{
					"allowed":       false,
					"limit_reached": true,
					"primary_window": map[string]any{
						"used_percent": 25, "limit_window_seconds": 18000, "reset_at": time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
					},
					"secondary_window": map[string]any{
						"used_percent": 100, "limit_window_seconds": 604800, "reset_at": reset7d.Format(time.RFC3339),
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type": "plus",
			"email":     "calibrate@example.com",
			"rate_limit": map[string]any{
				"allowed":       true,
				"limit_reached": false,
				"primary_window": map[string]any{
					"used_percent": 10, "limit_window_seconds": 18000, "reset_at": time.Now().Add(4 * time.Hour).UTC().Format(time.RFC3339),
				},
			},
		})
	}))
	defer usageServer.Close()
	h.handler.Quota = quota.NewClient(usageServer.URL)

	// 1. Estimated 429 cooldown calibrates to exact 7d reset on manual quota refresh.
	if err := h.pool.SetUpstreamCooldown(id, "quota", time.Now().Add(10*time.Minute), "HTTP 429 [backoff]", true); err != nil {
		t.Fatal(err)
	}
	res := adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/"+id+"/quota", "{}", true)
	if res.Code != http.StatusOK {
		t.Fatalf("quota refresh status=%d body=%s", res.Code, res.Body.String())
	}
	acc, _ := h.pool.Get(id)
	if acc.CooldownSource != "quota" || !acc.CooldownUntil.Equal(reset7d) || !acc.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("expected calibrated 7d quota cooldown, got source=%q until=%v upstream=%v", acc.CooldownSource, acc.CooldownUntil, acc.UpstreamCooldownUntil)
	}

	// 2. Manual quota refresh showing healthy clears an estimated 429 cooldown.
	if err := h.pool.ClearCooldown(id); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.SetUpstreamCooldown(id, "quota", time.Now().Add(10*time.Minute), "HTTP 429 [backoff]", true); err != nil {
		t.Fatal(err)
	}
	exhausted.Store(false)
	res = adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/"+id+"/quota", "{}", true)
	if res.Code != http.StatusOK {
		t.Fatalf("healthy quota refresh status=%d body=%s", res.Code, res.Body.String())
	}
	acc, _ = h.pool.Get(id)
	if !acc.CooldownUntil.IsZero() {
		t.Fatalf("manual healthy refresh did not clear estimated quota cooldown: %v", acc.CooldownUntil)
	}

	// 3. POST /clear-cooldown clears both upstream and quota cooldowns; unknown ID returns 404.
	if err := h.pool.SetUpstreamCooldown(id, "transient", time.Now().Add(30*time.Minute), "503", false); err != nil {
		t.Fatal(err)
	}
	clearRes := adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/"+id+"/clear-cooldown", "{}", true)
	if clearRes.Code != http.StatusOK {
		t.Fatalf("clear-cooldown status=%d body=%s", clearRes.Code, clearRes.Body.String())
	}
	acc, _ = h.pool.Get(id)
	if !acc.CooldownUntil.IsZero() || !acc.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("clear-cooldown did not clear cooldown: %+v", acc)
	}
	missing := adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/does-not-exist/clear-cooldown", "{}", true)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing clear-cooldown status=%d want=404", missing.Code)
	}
}
