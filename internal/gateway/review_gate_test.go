package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func failedSSE(code, message string) string {
	data, _ := json.Marshal(map[string]any{"type": "response.failed", "response": map[string]any{"status": "failed", "error": map[string]any{"code": code, "message": message, "type": "server_error"}}})
	return "event: response.failed\ndata: " + string(data) + "\n\n"
}

func errorSSE(message string) string {
	data, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"code": "server_error", "message": message, "type": "server_error"}})
	return "event: error\ndata: " + string(data) + "\n\n"
}

func TestInBandFailureFailsOverBeforeCommitForChatAndResponses(t *testing.T) {
	var hits atomic.Int32
	service, pool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte(failedSSE("rate_limit_exceeded", "quota exhausted")))
			return
		}
		_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_ok", "ok"))))
	})
	first := addGatewayAccount(t, pool, "inband-a@example.com", "access-a")
	addGatewayAccount(t, pool, "inband-b@example.com", "access-b")
	for _, path := range []string{"chat", "responses"} {
		recorder := httptest.NewRecorder()
		body := []byte(`{"model":"gpt-5","input":"hello"}`)
		if path == "chat" {
			body = []byte(`{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`)
		}
		if path == "chat" {
			service.ProxyChatCompletions(context.Background(), recorder, ProxyInput{Body: body})
		} else {
			service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: body})
		}
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, recorder.Code, recorder.Body.String())
		}
	}
	failures := int64(0)
	cooled := false
	for _, account := range pool.List() {
		failures += account.Stats.Failures
		cooled = cooled || !account.UpstreamCooldownUntil.IsZero()
	}
	_ = first
	if failures == 0 || !cooled {
		t.Fatal("in-band quota failure not recorded/cooled")
	}
	if hits.Load() < 3 {
		t.Fatalf("hits=%d, want failover attempts", hits.Load())
	}
}

func TestInBandFailureAfterCommitNeverSucceedsOrEmitsDone(t *testing.T) {
	service, pool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"delta\":\"partial\"}\n\n"))
		_, _ = w.Write([]byte(errorSSE("stream failed")))
	})
	id := addGatewayAccount(t, pool, "stream-fail@example.com", "access-stream")
	addGatewayAccount(t, pool, "stream-fail-b@example.com", "access-stream-b")
	recorder := httptest.NewRecorder()
	service.ProxyChatCompletions(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hello"}]}`)})
	out := recorder.Body.String()
	if !strings.Contains(out, "partial") || strings.Contains(out, "[DONE]") || strings.Contains(out, `"finish_reason":"`) {
		t.Fatalf("failed stream fabricated success: %s", out)
	}
	if !strings.Contains(out, "event: error") {
		t.Fatalf("failed stream lacks SSE error: %s", out)
	}
	failures := int64(0)
	for _, account := range pool.List() {
		failures += account.Stats.Failures
	}
	_ = id
	if failures == 0 {
		t.Fatal("post-commit in-band failure was not recorded")
	}

	recorder = httptest.NewRecorder()
	service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","stream":true,"input":"hello"}`)})
	if !strings.Contains(recorder.Body.String(), "event: error") {
		t.Fatal("responses stream did not surface in-band error")
	}
}

func TestInBandFailureNonStreamNoSuccessStatus(t *testing.T) {
	service, pool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(failedSSE("invalid_request_error", "bad input")))
	})
	addGatewayAccount(t, pool, "nonstream-fail@example.com", "access-fail")
	for _, chat := range []bool{true, false} {
		recorder := httptest.NewRecorder()
		if chat {
			service.ProxyChatCompletions(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","messages":[{"role":"user","content":"x"}]}`)})
		} else {
			service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"x"}`)})
		}
		if recorder.Code >= 200 && recorder.Code < 300 {
			t.Fatalf("chat=%v returned success status %d body=%s", chat, recorder.Code, recorder.Body.String())
		}
		if chat && strings.Contains(recorder.Body.String(), `"finish_reason":"stop"`) {
			t.Fatal("chat failure serialized stop finish")
		}
	}
}

func TestCallerCancellationDoesNotRecordFailureOrCooldown(t *testing.T) {
	service, pool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
	})
	id := addGatewayAccount(t, pool, "cancel@example.com", "access-cancel")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		recorder := httptest.NewRecorder()
		service.ProxyResponses(ctx, recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","stream":true,"input":"x"}`)})
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop after cancellation")
	}
	account, _ := pool.Get(id)
	if account.Stats.Failures != 0 || !account.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("caller cancellation recorded account failure/cooldown: %+v", account.Stats)
	}
}
