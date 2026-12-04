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
