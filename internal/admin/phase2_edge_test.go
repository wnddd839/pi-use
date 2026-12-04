package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pi-codex/internal/config"
	"pi-codex/internal/proxies"
)

func TestAccessEndpointsValidateBeforePersistAndUseOrigin(t *testing.T) {
	h := newAdminHarness(t)
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:8787"
	cfg.APIKeys = []string{"existing"}
	cfg.AdminPassword = "admin-secret"
	t.Setenv("PI_CODEX_ENV_FILE", t.TempDir()+"/pi-codex.env")
	h.handler.Runtime = config.NewRuntime(cfg)

	for name, tc := range map[string]struct {
		path string
		body string
	}{
		"password trailing JSON":  {"/admin/api/admin-password", `{"password":"pw"} {"x":1}`},
		"password invalid syntax": {"/admin/api/admin-password", `{"password":" pw"}`},
		"generate trailing JSON":  {"/admin/api/client-config/keys/generate", `{"mode":"add"} {"x":1}`},
		"generate bad mode":       {"/admin/api/client-config/keys/generate", `{"mode":"bad"}`},
	} {
		t.Run(name, func(t *testing.T) {
			res := adminRequest(h.handler, http.MethodPost, tc.path, tc.body, true)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=400 body=%s", res.Code, res.Body.String())
			}
		})
	}

	res := adminRequest(h.handler, http.MethodGet, "/admin/api/client-config", "", true)
	var payload struct {
		BaseURL string `json:"baseUrl"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload.BaseURL, "http://example.com/v1") {
		t.Fatalf("baseUrl does not use request origin: %q", payload.BaseURL)
	}
}

func TestDistinctAssignmentDoesNotReuseWhenNoUnusedProxy(t *testing.T) {
	h := newAdminHarness(t)
	h.handler.Proxies = proxies.Open(t.TempDir() + "/proxies.json")
	entry, _, err := h.handler.Proxies.Add("http://used.test:8080", "used", "manual")
	if err != nil {
		t.Fatal(err)
	}
	a1 := addPhase2Account(t, h, "unused-a1@test")
	a2 := addPhase2Account(t, h, "unused-a2@test")
	a3 := addPhase2Account(t, h, "already-bound@test")
	if _, err := h.pool.AssignProxies(map[string]string{a3: entry.URL}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"mode": "distinct", "accountIds": []string{a1, a2}, "proxyIds": []string{entry.ID}, "allowReuse": false})
	res := adminRequest(h.handler, http.MethodPost, "/admin/api/proxies/assign", string(body), true)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	var out struct {
		Assigned int    `json:"assigned"`
		Warning  string `json:"warning"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Assigned != 0 || out.Warning == "" {
		t.Fatalf("unexpected assignment response %#v", out)
	}
}

func TestSubscriptionFetchProxyConflictAndInitialSyncError(t *testing.T) {
	h := newAdminHarness(t)
	h.handler.Proxies = proxies.Open(t.TempDir() + "/proxies.json")
	entry, _, err := h.handler.Proxies.Add("http://fetch.test:8080", "fetch", "manual")
	if err != nil {
		t.Fatal(err)
	}
	conflict := adminRequest(h.handler, http.MethodPost, "/admin/api/proxies/subscriptions", `{"url":"http://example.com/sub","fetchProxy":"http://x.test:1","fetchProxyId":"`+entry.ID+`"}`, true)
	if conflict.Code != http.StatusBadRequest {
		t.Fatalf("conflict status=%d", conflict.Code)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failing.Close()
	body, _ := json.Marshal(map[string]any{"url": failing.URL + "/sub", "syncNow": true})
	res := adminRequest(h.handler, http.MethodPost, "/admin/api/proxies/subscriptions", string(body), true)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	var out struct {
		SyncError string `json:"syncError"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SyncError == "" {
		t.Fatalf("missing syncError: %s", res.Body.String())
	}
}

func TestPhase2DashboardContainsRequiredControls(t *testing.T) {
	html := string(indexHTML)
	for _, needle := range []string{
		`id="accessCard"`, `id="endpointList"`, `generateApiKey('add')`, `generateApiKey('replace')`,
		`toggleKeyVisibility`, `copyApiKey`, `deleteApiKey`, `generateAdminPassword`, `setCustomAdminPassword`, `disableAdminPassword`, `envFilePath`,
		`id="proxyCard"`, `subscriptionUrl`, `subscriptionFetchProxyId`, `proxyImportText`, `unsupportedNotice`,
		`probeAllProxies`, `autoAssignProxies`, `assignOnlyUnassigned`, `assignAllowReuse`, `clearFailedProxies`,
		`oauthProxyId`, `editProxyId`, `patch.proxyId`, `payload.proxyId`, `checkip`, `SHARED`,
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("dashboard missing %q", needle)
		}
	}
	if strings.Contains(html, "https://cdn") || strings.Contains(html, "http://cdn") {
		t.Fatal("dashboard must remain zero-CDN")
	}
}

func TestDeleteAPIKeyHotAppliesRemainingKeys(t *testing.T) {
	h := newAdminHarness(t)
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:8787"
	cfg.AdminPassword = "admin-secret"
	t.Setenv("PI_CODEX_ENV_FILE", t.TempDir()+"/pi-codex.env")
	if _, err := cfg.PersistAPIKeys([]string{"first-key", "second-key"}); err != nil {
		t.Fatal(err)
	}
	cfg.APIKeys = []string{"first-key", "second-key"}
	h.handler.Runtime = config.NewRuntime(cfg)
	res := adminRequest(h.handler, http.MethodDelete, "/admin/api/client-config/keys", `{"key":"first-key"}`, true)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	keys := h.handler.Runtime.APIKeys()
	if len(keys) != 1 || keys[0] != "second-key" {
		t.Fatalf("runtime keys not hot-applied: %#v", keys)
	}
}

func TestPublicAccountsMarkSharedProxyFromRawBindings(t *testing.T) {
	h := newAdminHarness(t)
	a1 := addPhase2Account(t, h, "shared-a@test")
	a2 := addPhase2Account(t, h, "shared-b@test")
	if _, err := h.pool.AssignProxies(map[string]string{a1: "http://u1:p1@shared.test:8080", a2: "http://u2:p2@shared.test:8080"}); err != nil {
		t.Fatal(err)
	}
	res := adminRequest(h.handler, http.MethodGet, "/admin/api/accounts", "", true)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d", res.Code)
	}
	if strings.Count(res.Body.String(), `"sharedProxy":true`) != 0 {
		t.Fatalf("different credentials must not be false-positive shared solely by mask: %s", res.Body.String())
	}
	if _, err := h.pool.AssignProxies(map[string]string{a1: "http://u:p@shared.test:8080", a2: "http://u:p@shared.test:8080"}); err != nil {
		t.Fatal(err)
	}
	res = adminRequest(h.handler, http.MethodGet, "/admin/api/accounts", "", true)
	if strings.Count(res.Body.String(), `"sharedProxy":true`) != 2 {
		t.Fatalf("expected two shared markers: %s", res.Body.String())
	}
}
