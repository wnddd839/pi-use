package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/upstream"
)

func addGatewayAccount(t *testing.T, accountPool *pool.Pool, email, access string) string {
	t.Helper()
	id, err := accountPool.UpsertOAuth(oauth.Completion{
		Label:    email,
		ClientID: "oaiapp_test",
		Token: oauth.TokenSet{
			AccessToken: access, RefreshToken: "refresh-" + access, IDToken: "id", Scope: oauth.Scope,
			ExpiresAt: time.Now().Add(time.Hour), Email: email, Subject: "sub-" + email, ChatGPTAccountID: "chatgpt-" + email,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accountPool.Close() })
	return id
}

func newGatewayHarness(t *testing.T, handler http.HandlerFunc) (*Service, *pool.Pool, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	accountPool, err := pool.OpenWithClock(t.TempDir()+"/state.json", time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(ctx context.Context, account pool.AccountSnapshot) (oauth.TokenSet, error) {
		return oauth.TokenSet{}, fmt.Errorf("unexpected refresh")
	}
	service := NewService(accountPool, upstream.NewClient(server.URL), refresh, 3, time.Minute)
	service.KeepAliveInterval = 0
	t.Cleanup(server.Close)
	return service, accountPool, server
}

func finalSSE(response map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"type": "response.completed", "response": response})
	return "event: response.completed\ndata: " + string(raw) + "\n\n"
}

func simpleResponse(id, text string) map[string]any {
	return map[string]any{
		"id": id, "created_at": 123, "model": "gpt-5", "status": "completed",
		"output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": text}}}},
		"usage":  map[string]any{"input_tokens": 2, "output_tokens": 4, "total_tokens": 6},
	}
}

func TestProxyResponsesFailsOverQuotaBeforeCommit(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hit := hits.Add(1)
		if hit == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_ok", "ok"))))
	})
	firstID := addGatewayAccount(t, accountPool, "a@example.com", "access-a")
	addGatewayAccount(t, accountPool, "b@example.com", "access-b")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello"}`), SessionID: "conversation"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want quota failure plus failover success", hits.Load())
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["id"] != "resp_ok" {
		t.Fatalf("unexpected aggregated response: %+v", response)
	}
	cooling := 0
	for _, account := range accountPool.List() {
		if account.UpstreamCooldownReason != "" {
			cooling++
		}
		if account.ID == firstID && account.Stats.Requests == 0 {
			t.Error("first account was never acquired")
		}
	}
	if cooling != 1 {
		t.Fatalf("upstream-cooled accounts = %d, want 1", cooling)
	}
}

func TestClientErrorIsVerbatimAndNeverFailsOver(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad input","type":"invalid_request_error"}}`))
	})
	addGatewayAccount(t, accountPool, "a@example.com", "access-a")
	addGatewayAccount(t, accountPool, "b@example.com", "access-b")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":""}`)})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", recorder.Code)
	}
	if strings.TrimSpace(recorder.Body.String()) != `{"error":{"message":"bad input","type":"invalid_request_error"}}` {
		t.Fatalf("client error was not verbatim: %s", recorder.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("client error triggered failover: hits=%d", hits.Load())
	}
}

func TestAuthErrorForcesOneRefreshAndRetriesSameAccount(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hit := hits.Add(1)
		if hit == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"expired"}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer rotated-access" {
			t.Errorf("retry did not use rotated access token: %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_refresh", "refreshed"))))
	})
	id := addGatewayAccount(t, accountPool, "auth@example.com", "stale-access")
	var refreshCalls atomic.Int32
	service.Refresh = func(ctx context.Context, account pool.AccountSnapshot) (oauth.TokenSet, error) {
		refreshCalls.Add(1)
		if account.RefreshToken != "refresh-stale-access" {
			t.Errorf("wrong refresh token: %q", account.RefreshToken)
		}
		return oauth.TokenSet{AccessToken: "rotated-access", RefreshToken: "rotated-refresh", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello"}`)})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if hits.Load() != 2 || refreshCalls.Load() != 1 {
		t.Fatalf("hits=%d refreshCalls=%d, want 2/1", hits.Load(), refreshCalls.Load())
	}
	account, _ := accountPool.Get(id)
	if account.RefreshToken != "rotated-refresh" {
		t.Fatalf("rotated refresh token not persisted in pool: %+v", account)
	}
}

func TestModelsSingleflightCachesConcurrentCalls(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		hits.Add(1)
		time.Sleep(30 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-test","object":"model"}]}`))
	})
	addGatewayAccount(t, accountPool, "models@example.com", "access-models")
	const workers = 20
	var wg sync.WaitGroup
	errs := make([]error, workers)
	bodies := make([][]byte, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			bodies[i], errs[i] = service.Models(context.Background())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
		if !strings.Contains(string(bodies[i]), "gpt-test") {
			t.Fatalf("worker %d missing model body: %s", i, bodies[i])
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("models upstream hits = %d, want singleflight hit 1", hits.Load())
	}
}

func TestProxyChatCompletionsNonStreamEndToEnd(t *testing.T) {
	var sawTranslatedInput atomic.Bool
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("invalid upstream payload: %v", err)
		}
		if input, ok := payload["input"].([]any); ok && len(input) == 2 {
			sawTranslatedInput.Store(true)
		}
		if payload["stream"] != true || payload["store"] != false {
			t.Errorf("upstream stream/store not forced: %+v", payload)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_chat", "chat answer"))))
	})
	addGatewayAccount(t, accountPool, "chat@example.com", "access-chat")
	recorder := httptest.NewRecorder()
	service.ProxyChatCompletions(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hello"}]}`)})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !sawTranslatedInput.Load() {
		t.Fatal("chat messages were not translated to Responses input")
	}
	var chat map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &chat); err != nil {
		t.Fatal(err)
	}
	if chat["object"] != "chat.completion" {
		t.Fatalf("object = %v", chat["object"])
	}
	choice := chat["choices"].([]any)[0].(map[string]any)
	if choice["message"].(map[string]any)["content"] != "chat answer" {
		t.Fatalf("chat content incorrect: %+v", choice)
	}
}

func TestNonStreamTruncatedUpstreamFailsOverBeforeCommit(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hit := hits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if hit == 1 {
			_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"delta\":\"partial\"}\n\n"))
			return
		}
		_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_retry", "recovered"))))
	})
	addGatewayAccount(t, accountPool, "truncate-a@example.com", "access-truncate-a")
	addGatewayAccount(t, accountPool, "truncate-b@example.com", "access-truncate-b")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello"}`), SessionID: "truncated-conversation"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits=%d, want truncated stream plus failover", hits.Load())
	}
	if !strings.Contains(recorder.Body.String(), "resp_retry") {
		t.Fatalf("failover response missing: %s", recorder.Body.String())
	}
	transientCooled := 0
	for _, account := range accountPool.List() {
		if account.CooldownSource == "upstream" && account.Stats.TransientFailures == 1 {
			transientCooled++
		}
	}
	if transientCooled != 1 {
		t.Fatalf("transient-cooled accounts=%d, want 1", transientCooled)
	}
}

func TestStreamingNeverFailsOverAfterCommit(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"delta\":\"partial\"}\n\n"))
	})
	addGatewayAccount(t, accountPool, "stream-a@example.com", "access-stream-a")
	addGatewayAccount(t, accountPool, "stream-b@example.com", "access-stream-b")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello","stream":true}`)})
	if recorder.Code != http.StatusOK {
		t.Fatalf("stream status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("stream retried after downstream commit: hits=%d", hits.Load())
	}
	if !strings.Contains(recorder.Body.String(), "response.output_text.delta") {
		t.Fatalf("partial upstream event was not forwarded before EOF:\n%s", recorder.Body.String())
	}
}

func TestResponsesRejectsJSONNullAsNonObject(t *testing.T) {
	var hits atomic.Int32
	service, accountPool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	addGatewayAccount(t, accountPool, "null@example.com", "access-null")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`null`)})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("null request reached upstream %d times", hits.Load())
	}
}
