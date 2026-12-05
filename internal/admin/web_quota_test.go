package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pi-codex/internal/gateway"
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
		t.Fatal("more-menu must not call event.stopPropagation() inline before delegated #accounts click handler")
	}
	for _, want := range []string{
		`class="client-row-top"`,
		`class="client-row-bottom"`,
		`class="subkey-form-box"`,
		`class="subkey-order-list"`,
		`data-action="toggle"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing expected UI structure %q", want)
		}
	}
}
