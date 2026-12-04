package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/admin"
	"pi-codex/internal/config"
	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

type serverHarness struct {
	handler      http.Handler
	pool         *pool.Pool
	upstreamHits *atomic.Int32
}

func sseCompleted(response map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"type": "response.completed", "response": response})
	return "event: response.completed\ndata: " + string(raw) + "\n\n"
}

func testResponse() map[string]any {
	return map[string]any{
		"id": "resp_server", "created_at": 123, "model": "gpt-5", "status": "completed",
		"output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": "server answer"}}}},
		"usage":  map[string]any{"input_tokens": 1, "output_tokens": 2, "total_tokens": 3},
	}
}

func newServerHarness(t *testing.T) serverHarness {
	t.Helper()
	h := serverHarness{upstreamHits: &atomic.Int32{}}
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.upstreamHits.Add(1)
		switch r.URL.Path {
		case "/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-test","object":"model"}]}`))
		case "/responses":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(sseCompleted(testResponse())))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstreamServer.Close)
	accountPool, err := pool.OpenWithClock(t.TempDir()+"/state.json", time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accountPool.Close() })
	h.pool = accountPool
	if _, err := accountPool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "server-access", RefreshToken: "server-refresh", IDToken: "id", Scope: oauth.Scope, ExpiresAt: time.Now().Add(time.Hour), Email: "server@example.com", Subject: "sub-server",
	}}); err != nil {
		t.Fatal(err)
	}
	refresh := func(ctx context.Context, account pool.AccountSnapshot) (oauth.TokenSet, error) {
		return oauth.TokenSet{}, fmt.Errorf("unexpected refresh")
	}
	gatewayService := gateway.NewService(accountPool, upstream.NewClient(upstreamServer.URL), refresh, 2, time.Minute)
	gatewayService.KeepAliveInterval = 0
	manager := oauth.NewManager(oauth.ManagerConfig{AuthorizeURL: "https://auth.test", Resource: "resource", RedirectURI: "http://127.0.0.1:1455/auth/callback", AgentName: "Pi", HostID: accountPool.HostID()})
	adminHandler := &admin.Handler{Pool: accountPool, OAuth: manager, Quota: quota.NewClient("http://127.0.0.1:1"), Gateway: gatewayService, AdminPassword: "admin-secret", CallbackListening: func() bool { return false }}
	cfg := config.Default()
	cfg.APIKeys = []string{"downstream-key"}
	cfg.MaxBodyBytes = 2048
	h.handler = NewHandler(cfg, gatewayService, adminHandler)
	return h
}

func perform(handler http.Handler, method, path, body, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestHealthReadyModelsAndAPIAuth(t *testing.T) {
	h := newServerHarness(t)
	if response := perform(h.handler, http.MethodGet, "/health", "", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"ok"`) {
		t.Fatalf("health failed: %d %s", response.Code, response.Body.String())
	}
	ready := perform(h.handler, http.MethodGet, "/readyz", "", "")
	if ready.Code != http.StatusOK || !strings.Contains(ready.Body.String(), `"healthy":1`) {
		t.Fatalf("readyz failed: %d %s", ready.Code, ready.Body.String())
	}
	if response := perform(h.handler, http.MethodGet, "/v1/models", "", "wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key status=%d", response.Code)
	}
	if response := perform(h.handler, http.MethodGet, "/v1/models", "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("missing key status=%d", response.Code)
	}
	response := perform(h.handler, http.MethodGet, "/v1/models", "", "downstream-key")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "gpt-test") {
		t.Fatalf("models failed: %d %s", response.Code, response.Body.String())
	}
}

func TestResponsesNonStreamThroughServer(t *testing.T) {
	h := newServerHarness(t)
	response := perform(h.handler, http.MethodPost, "/v1/responses", `{"model":"gpt-5","input":"hello"}`, "downstream-key")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["id"] != "resp_server" {
		t.Fatalf("unexpected response: %+v", body)
	}
}

func TestStreamingResponsesAndChatCompletionsThroughServer(t *testing.T) {
	h := newServerHarness(t)
	streaming := perform(h.handler, http.MethodPost, "/responses", `{"model":"gpt-5","input":"hello","stream":true}`, "downstream-key")
	if streaming.Code != http.StatusOK {
		t.Fatalf("stream status=%d body=%s", streaming.Code, streaming.Body.String())
	}
	if contentType := streaming.Header().Get("Content-Type"); contentType != "text/event-stream" {
		t.Fatalf("stream content type = %q", contentType)
	}
	if !strings.Contains(streaming.Body.String(), "event: response.completed") {
		t.Fatalf("responses SSE was not passed through:\n%s", streaming.Body.String())
	}
	chat := perform(h.handler, http.MethodPost, "/v1/chat/completions", `{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`, "downstream-key")
	if chat.Code != http.StatusOK {
		t.Fatalf("chat status=%d body=%s", chat.Code, chat.Body.String())
	}
	var chatBody map[string]any
	if err := json.Unmarshal(chat.Body.Bytes(), &chatBody); err != nil {
		t.Fatal(err)
	}
	if chatBody["object"] != "chat.completion" {
		t.Fatalf("unexpected chat object: %+v", chatBody)
	}
	chatStream := perform(h.handler, http.MethodPost, "/chat/completions", `{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hello"}]}`, "downstream-key")
	if chatStream.Code != http.StatusOK || !strings.Contains(chatStream.Body.String(), "chat.completion.chunk") || !strings.Contains(chatStream.Body.String(), "data: [DONE]") {
		t.Fatalf("chat stream incorrect: %d\n%s", chatStream.Code, chatStream.Body.String())
	}
}

func TestBodyCapAndAdminAliases(t *testing.T) {
	h := newServerHarness(t)
	tooLarge := strings.Repeat("x", 4096)
	response := perform(h.handler, http.MethodPost, "/v1/responses", `{"model":"gpt-5","input":"`+tooLarge+`"}`, "downstream-key")
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d body=%s", response.Code, response.Body.String())
	}
	if response := perform(h.handler, http.MethodGet, "/", "", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "pi-codex") {
		t.Fatalf("root admin UI failed: %d", response.Code)
	}
	if response := perform(h.handler, http.MethodGet, "/admin", "", ""); response.Code != http.StatusTemporaryRedirect {
		t.Fatalf("admin redirect status=%d", response.Code)
	}
	if response := perform(h.handler, http.MethodGet, "/direct-admin/", "", ""); response.Code != http.StatusOK {
		t.Fatalf("direct admin status=%d", response.Code)
	}
}

func TestConcurrentDownstreamRequestsAreRaceFree(t *testing.T) {
	h := newServerHarness(t)
	const workers = 24
	var wg sync.WaitGroup
	errorsCh := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"model":"gpt-5","input":"request %d"}`, i)
			response := perform(h.handler, http.MethodPost, "/v1/responses", body, "downstream-key")
			if response.Code != http.StatusOK {
				errorsCh <- fmt.Sprintf("worker %d status=%d body=%s", i, response.Code, response.Body.String())
			}
		}(i)
	}
	wg.Wait()
	close(errorsCh)
	for message := range errorsCh {
		t.Error(message)
	}
	if h.upstreamHits.Load() != workers {
		t.Fatalf("upstream hits = %d, want %d", h.upstreamHits.Load(), workers)
	}
}
