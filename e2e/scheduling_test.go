package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (g *gateway) call(t *testing.T, method, path, key string, payload any, want int) ([]byte, http.Header) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequest(method, g.base+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		t.Fatalf("%s %s: got HTTP %d, want %d: %s (%v)", method, path, res.StatusCode, want, body, err)
	}
	return body, res.Header
}

func (g *gateway) accountIDs(t *testing.T) map[string]string {
	t.Helper()
	raw, _ := g.call(t, "GET", "/admin/api/accounts", "", nil, 200)
	var view struct {
		Accounts []struct{ ID, Label string }
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]string)
	for _, item := range view.Accounts {
		ids[item.Label] = item.ID
	}
	return ids
}

func TestLeastUsageAndSessionCacheHints(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	first := account("first", "tok-first")
	first["enabled"] = false
	first["createdAt"] = "2020-01-01T00:00:00Z"
	g.importAccounts(t, first, account("second", "tok-second"))
	ids := g.accountIDs(t)

	post := func(path string, body map[string]any, headers map[string]string, token string) recordedRequest {
		t.Helper()
		mark := fake.mark()
		if status, raw, _ := g.post(t, path, body, headers); status != 200 {
			t.Fatalf("request status %d: %s", status, raw)
		}
		reqs := fake.since(mark)
		if len(reqs) != 1 || reqs[0].Auth != "Bearer "+token {
			t.Fatalf("expected one call to %s, got %+v", token, reqs)
		}
		return reqs[0]
	}
	responses := map[string]any{"model": "gpt-5.1", "input": "hello"}
	initial := post("/v1/responses", responses, map[string]string{"X-Opencode-Session": "project-convo"}, "tok-second")
	g.call(t, "POST", "/admin/api/accounts/"+ids["first"]+"/enable", "", nil, 200)

	continued := post("/v1/responses", responses, map[string]string{"X-Session-Id": "project-convo", "X-Client-Request-Id": "this-turn"}, "tok-second")
	if key, _ := initial.Body["prompt_cache_key"].(string); len(key) != 64 || key != continued.Body["prompt_cache_key"] ||
		initial.Headers["session-id"] == "" || initial.Headers["session-id"] != continued.Headers["session-id"] ||
		strings.HasPrefix(continued.Headers["session-id"], "prefix:") ||
		continued.Headers["x-client-request-id"] == "" || continued.Headers["x-client-request-id"] == initial.Headers["x-client-request-id"] ||
		continued.Headers["x-client-request-id"] == "this-turn" {
		t.Fatalf("session/cache routing hint drifted: %+v %+v", initial, continued)
	}
	for range 2 {
		ordinary := post("/v1/responses", responses, nil, "tok-first")
		if ordinary.Body["prompt_cache_key"] != nil {
			t.Fatal("request without a session acquired a cache key")
		}
	}
	responses["prompt_cache_key"] = "client-cache"
	explicit1 := post("/v1/responses", responses, map[string]string{"X-Session-Id": "project-convo"}, "tok-second")
	explicit2 := post("/v1/responses", responses, map[string]string{"X-Session-Id": "project-convo"}, "tok-second")
	explicitKey, _ := explicit1.Body["prompt_cache_key"].(string)
	if len(explicitKey) != 64 || explicitKey != explicit2.Body["prompt_cache_key"] || explicitKey == initial.Body["prompt_cache_key"] || explicitKey == "client-cache" {
		t.Fatalf("explicit prompt_cache_key was not stably account-scoped: %+v %+v", explicit1, explicit2)
	}

	chat := func(token string, messages ...map[string]string) recordedRequest {
		return post("/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": messages}, nil, token)
	}
	system := map[string]string{"role": "system", "content": "answer briefly"}
	user := map[string]string{"role": "user", "content": "first turn"}
	next := map[string]string{"role": "user", "content": "another turn"}
	start := chat("tok-first", system, user)
	followup := chat("tok-first", system, user, map[string]string{"role": "assistant", "content": "done"}, next)
	independent := chat("tok-second", system, next)
	if key := start.Body["prompt_cache_key"]; key == nil || key != followup.Body["prompt_cache_key"] || key == independent.Body["prompt_cache_key"] {
		t.Fatalf("chat prefix affinity wrong: %v, %v, %v", start.Body, followup.Body, independent.Body)
	}
	if start.Headers["session-id"] == "" || start.Headers["session-id"] != followup.Headers["session-id"] || strings.HasPrefix(start.Headers["session-id"], "prefix:") {
		t.Fatalf("chat session-id not normalized per account: %+v %+v", start.Headers, followup.Headers)
	}
}

func TestQuotaFailoverBeyondDefaultRetryBudget(test *testing.T) {
	fake := newFakeUpstream(test)
	gateway := startGateway(test, fake)
	var accounts []map[string]any
	tokens := []string{"tok-quota-a", "tok-quota-b", "tok-quota-c", "tok-ok"}
	for index, token := range tokens {
		entry := account(token, token)
		entry["createdAt"] = time.Date(2020, 1, index+1, 0, 0, 0, 0, time.UTC)
		accounts = append(accounts, entry)
	}
	gateway.importAccounts(test, accounts...)
	mark := fake.mark()
	status, body, header := gateway.post(test, "/v1/responses", map[string]any{
		"model": "gpt-5.1", "input": "continue", "stream": true,
	}, map[string]string{"Session-Id": "quota-session"})
	if status != http.StatusOK || header.Get("Retry-After") != "" || !bytes.Contains(body, []byte("response.completed")) || bytes.Contains(body, []byte("usage_limit_exceeded")) {
		test.Fatalf("status=%d body=%s", status, body)
	}
	requests := fake.since(mark)
	if len(requests) != len(tokens) {
		test.Fatalf("got %d attempts, want %d", len(requests), len(tokens))
	}
	seenSessions := make(map[string]bool, len(requests))
	seenReqIDs := make(map[string]bool, len(requests))
	seenCacheKeys := make(map[string]bool, len(requests))
	for index, request := range requests {
		if request.Auth != "Bearer "+tokens[index] {
			test.Fatalf("wrong account on attempt %d: %s", index+1, request.Auth)
		}
		sid := request.Headers["session-id"]
		rid := request.Headers["x-client-request-id"]
		ck, _ := request.Body["prompt_cache_key"].(string)
		if sid == "" || rid == "" || ck == "" || seenSessions[sid] || seenReqIDs[rid] || seenCacheKeys[ck] {
			test.Fatalf("failover leaked correlation identifiers on attempt %d: sid=%q rid=%q ck=%q", index+1, sid, rid, ck)
		}
		seenSessions[sid], seenReqIDs[rid], seenCacheKeys[ck] = true, true, true
	}
}

func TestScopedSubKeys(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	outside := account("outside", "tok-outside")
	outside["createdAt"] = "2020-01-01T00:00:00Z"
	g.importAccounts(t, outside, account("allowed", "tok-allowed"), account("quota", "tok-quota"))
	ids := g.accountIDs(t)
	const keysPath = "/admin/api/sub-keys"
	g.call(t, "POST", keysPath, "", map[string]any{"accounts": []string{}}, 400)
	g.call(t, "POST", keysPath, "", map[string]any{"accounts": []string{"nonexistent"}}, 400)
	raw, _ := g.call(t, "POST", keysPath, "", map[string]any{"name": "Team", "accounts": []string{ids["quota"], ids["allowed"]}}, 201)
	var created struct {
		Key          struct{ ID, Strategy string }
		GeneratedKey string
	}
	if err := json.Unmarshal(raw, &created); err != nil || created.Key.Strategy != "least_usage" || created.GeneratedKey == "" {
		t.Fatalf("create result invalid: %v", err)
	}
	key, path := created.GeneratedKey, keysPath+"/"+created.Key.ID
	g.call(t, "PATCH", path, "", map[string]any{"strategy": "fill_first"}, 200)
	list, _ := g.call(t, "GET", keysPath, "", nil, 200)
	if bytes.Contains(list, []byte(key)) {
		t.Fatal("list leaked the child secret")
	}
	g.call(t, "PATCH", path, "", map[string]any{"accounts": []string{}}, 400)

	responses := map[string]any{"model": "gpt-5.1", "input": "hello"}
	if status, raw, _ := g.post(t, "/responses", responses, map[string]string{"X-Session-Id": "shared-id"}); status != 200 {
		t.Fatalf("unrestricted request status %d: %s", status, raw)
	}
	g.call(t, "GET", "/v1/models", g.key, nil, 200) // Populate the unrestricted cache.
	mark := fake.mark()
	headers := map[string]string{"Authorization": "Bearer " + key, "X-Session-Id": "shared-id"}
	if status, raw, _ := g.post(t, "/responses", responses, headers); status != 200 {
		t.Fatalf("scoped retry status %d: %s", status, raw)
	}
	reqs := fake.since(mark)
	if len(reqs) != 2 || reqs[0].Auth != "Bearer tok-quota" || reqs[1].Auth != "Bearer tok-allowed" ||
		reqs[0].Body["prompt_cache_key"] == nil || reqs[1].Body["prompt_cache_key"] == nil ||
		reqs[0].Body["prompt_cache_key"] == reqs[1].Body["prompt_cache_key"] ||
		reqs[0].Headers["session-id"] == reqs[1].Headers["session-id"] ||
		reqs[0].Headers["x-client-request-id"] == reqs[1].Headers["x-client-request-id"] {
		t.Fatalf("scoped failover or account isolation wrong: %+v", reqs)
	}
	rootReq := fake.responsesRequests()[0]
	if rootReq.Auth != "Bearer tok-outside" || rootReq.Body["prompt_cache_key"] == reqs[1].Body["prompt_cache_key"] {
		t.Fatal("session pins or generated cache keys were not isolated by API key")
	}
	mark = fake.mark()
	g.call(t, "GET", "/v1/models/gpt-6.2-sol", key, nil, 200)
	if reqs := fake.since(mark); len(reqs) != 1 || reqs[0].Auth != "Bearer tok-allowed" {
		t.Fatalf("model detail did not use only the scoped account: %+v", reqs)
	}

	mark = fake.mark()
	events, status := g.postSSE(t, "/chat/completions", map[string]any{"model": "gpt-5.1", "stream": true,
		"messages": []any{map[string]any{"role": "user", "content": "TOOL"}},
	}, headers)
	if calls := fake.since(mark); status != 200 || len(events) == 0 || len(calls) != 1 || calls[0].Auth != "Bearer tok-allowed" {
		t.Fatalf("scoped Chat streaming request failed: %d", status)
	}
	var usage struct {
		ByKey []struct {
			Key, Label                          string
			Requests, CachedTokens, InputTokens int
			CacheHitRate                        float64
		}
	}
	stats, _ := g.call(t, "GET", "/admin/api/usage", "", nil, 200)
	if err := json.Unmarshal(stats, &usage); err != nil || len(usage.ByKey) != 2 {
		t.Fatalf("usage breakdown invalid: %s (%v)", stats, err)
	}
	child := usage.ByKey[0]
	if child.Key != created.Key.ID || child.Label != "Team" || child.Requests != 2 || child.CachedTokens != 4 || child.InputTokens != 32 || child.CacheHitRate != 0.125 || strings.Contains(string(stats), key) {
		t.Fatalf("child usage invalid: %+v", child)
	}

	g.call(t, "PATCH", path, "", map[string]any{"accounts": []string{ids["allowed"]}}, 200)
	g.call(t, "DELETE", "/admin/api/accounts/"+ids["allowed"], "", nil, 200)
	mark = fake.mark()
	g.call(t, "POST", "/v1/responses", key, responses, 503)
	if reqs := fake.since(mark); len(reqs) != 0 {
		t.Fatalf("deleted scope fell back to the global pool: %+v", reqs)
	}

	if err := g.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = g.cmd.Wait()
	g = startGatewayIn(t, fake, g.dir)
	g.call(t, "POST", "/v1/responses", key, responses, 503) // Scope survived restart.
	g.call(t, "PATCH", path, "", map[string]any{"accounts": []string{ids["outside"]}, "strategy": "round_robin"}, 200)
	g.call(t, "POST", "/v1/responses", key, responses, 200)
	g.call(t, "PATCH", path, "", map[string]any{"enabled": false}, 200)
	g.call(t, "POST", "/v1/responses", key, responses, 401)
	g.call(t, "DELETE", path, "", nil, 204)
	g.call(t, "PATCH", path, "", map[string]any{"enabled": true}, 404)
}

func TestPerAccountHostIDReconnectAndQuietCooldown(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)

	startOAuth := func(payload map[string]any) *url.URL {
		t.Helper()
		raw, _ := g.call(t, "POST", "/admin/api/oauth/start", "", payload, 200)
		var out struct {
			AuthorizeURL string `json:"authorizeUrl"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(out.AuthorizeURL)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}

	firstAuth := startOAuth(map[string]any{"label": "acct-1"})
	secondAuth := startOAuth(map[string]any{"label": "acct-2"})
	host1 := firstAuth.Query().Get("ext_agent_host_id")
	host2 := secondAuth.Query().Get("ext_agent_host_id")
	if !strings.HasPrefix(host1, "urn:uuid:") || !strings.HasPrefix(host2, "urn:uuid:") || host1 == host2 {
		t.Fatalf("new accounts did not receive distinct per-account host IDs: %q vs %q", host1, host2)
	}
	if firstAuth.Query().Get("client_id") != "dynamic_agent_client" {
		t.Fatalf("new account client_id=%q, want dynamic_agent_client", firstAuth.Query().Get("client_id"))
	}

	existing := account("reconnect", "tok-reconnect")
	existing["clientId"] = "oaiapp_existing_123"
	existing["hostId"] = "11111111-2222-4333-8444-555555555555"
	legacy := account("legacy", "tok-legacy")
	legacy["clientId"] = "oaiapp_legacy_456"
	short429 := account("short429", "tok-short-429")
	short429["webSessionCookie"] = "st-good"
	g.importAccounts(t, existing, legacy, short429)
	ids := g.accountIDs(t)

	reconnectAuth := startOAuth(map[string]any{"accountId": ids["reconnect"]})
	if reconnectAuth.Query().Get("client_id") != "oaiapp_existing_123" ||
		reconnectAuth.Query().Get("ext_agent_host_id") != "urn:uuid:11111111-2222-4333-8444-555555555555" {
		t.Fatalf("reconnect did not reuse account client_id/host_id: %s", reconnectAuth.RawQuery)
	}
	legacyAuth := startOAuth(map[string]any{"accountId": ids["legacy"]})
	if legacyAuth.Query().Get("client_id") != "oaiapp_legacy_456" || !strings.HasPrefix(legacyAuth.Query().Get("ext_agent_host_id"), "urn:uuid:") {
		t.Fatalf("legacy reconnect did not reuse client_id with a fresh host_id: %s", legacyAuth.RawQuery)
	}

	// Disable the other accounts so short429 hits 429; verify zero background
	// web-quota calls and zero automatic "Reply OK only." probes after cooldown.
	g.call(t, "POST", "/admin/api/accounts/"+ids["reconnect"]+"/disable", "", nil, 200)
	g.call(t, "POST", "/admin/api/accounts/"+ids["legacy"]+"/disable", "", nil, 200)
	beforeResponses := len(fake.responsesRequests())
	status, _, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "hi"}, nil)
	if status != http.StatusTooManyRequests {
		t.Fatalf("short429 status=%d, want 429", status)
	}
	time.Sleep(400 * time.Millisecond)
	if fake.webHits.Load() != 0 {
		t.Fatalf("429 triggered %d automatic chatgpt.com web requests, want 0", fake.webHits.Load())
	}
	for _, req := range fake.responsesRequests()[beforeResponses:] {
		if strings.Contains(req.Raw, "Reply OK only.") {
			t.Fatalf("unexpected synthetic recovery probe sent: %s", req.Raw)
		}
	}
}
