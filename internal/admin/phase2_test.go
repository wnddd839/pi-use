package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pi-codex/internal/config"
	"pi-codex/internal/oauth"
	"pi-codex/internal/proxies"
)

func addPhase2Account(t *testing.T, h adminHarness, email string) string {
	t.Helper()
	id, err := h.pool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{AccessToken: "a", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Hour), Email: email, Subject: email}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestProxyIDBindingAndDistinctAssignment(t *testing.T) {
	h := newAdminHarness(t)
	h.handler.Proxies = proxies.Open(t.TempDir() + "/proxies.json")
	entry1, _, err := h.handler.Proxies.Add("http://proxy1.test:8080", "one", "manual")
	if err != nil {
		t.Fatal(err)
	}
	entry2, _, err := h.handler.Proxies.Add("http://proxy2.test:8080", "two", "manual")
	if err != nil {
		t.Fatal(err)
	}
	a1 := addPhase2Account(t, h, "a1@test")
	a2 := addPhase2Account(t, h, "a2@test")
	res := adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+a1, `{"proxyId":"`+entry1.ID+`"}`, true)
	if res.Code != http.StatusOK {
		t.Fatalf("patch proxyId %d %s", res.Code, res.Body.String())
	}
	account, _ := h.pool.Get(a1)
	if account.Proxy != entry1.URL {
		t.Fatalf("proxy not bound: %q", account.Proxy)
	}
	body, _ := json.Marshal(map[string]any{"mode": "distinct", "accountIds": []string{a1, a2}, "proxyIds": []string{entry1.ID, entry2.ID}})
	res = adminRequest(h.handler, http.MethodPost, "/admin/api/proxies/assign", string(body), true)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"assigned":2`) {
		t.Fatalf("assign %d %s", res.Code, res.Body.String())
	}
	first, _ := h.pool.Get(a1)
	second, _ := h.pool.Get(a2)
	if first.Proxy == "" || second.Proxy == "" || first.Proxy == second.Proxy {
		t.Fatalf("not distinct: %q %q", first.Proxy, second.Proxy)
	}
	res = adminRequest(h.handler, http.MethodPatch, "/admin/api/accounts/"+a1, `{"proxy":"http://x.test:1","proxyId":"`+entry1.ID+`"}`, true)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("mutual exclusion status %d", res.Code)
	}
}

func TestProxyProbeEndpointAndHotRuntimeKeys(t *testing.T) {
	h := newAdminHarness(t)
	h.handler.Proxies = proxies.Open(t.TempDir() + "/proxies.json")
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ip":"203.0.113.9"}`)) }))
	defer probe.Close()
	h.handler.ProbeEndpoint = probe.URL
	res := adminRequest(h.handler, http.MethodPost, "/admin/api/proxies/probe", `{}`, true)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "203.0.113.9") {
		t.Fatalf("probe %d %s", res.Code, res.Body.String())
	}
	cfg := config.Default()
	cfg.APIKeys = []string{"old"}
	runtime := config.NewRuntime(cfg)
	h.handler.Runtime = runtime
	runtime.SetAPIKeys([]string{"new"})
	if len(runtime.APIKeys()) != 1 || runtime.APIKeys()[0] != "new" {
		t.Fatal("runtime hot reload failed")
	}
}
