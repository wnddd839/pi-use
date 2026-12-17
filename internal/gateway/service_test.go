package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	var cooled int
	for _, account := range accountPool.List() {
		if account.UpstreamCooldownUntil.After(time.Now()) {
			cooled++
		}
	}
	if cooled != 1 {
		t.Fatalf("interrupted stream cooled %d accounts, want 1", cooled)
	}
}

func TestFirstEventFailover(t *testing.T) {
	for _, endpoint := range []string{"responses", "chat"} {
		t.Run(endpoint, func(t *testing.T) {
			var hits atomic.Int32
			service, accounts, _ := newGatewayHarness(t, func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "text/event-stream")
				hits.Add(1)
				switch request.Header.Get("Authorization") {
				case "Bearer primary":
					_, _ = io.WriteString(writer, failedSSE("rate_limit_exceeded", "quota exhausted"))
					return
				case "Bearer secondary":
					_, _ = io.WriteString(writer, "event: response.created\ndata: {\"response\":{\"id\":\"resp_discard\"}}\n\n")
					_, _ = io.WriteString(writer, "data: {\"type\":\"response.in_progress\"}\n\n")
					_, _ = io.WriteString(writer, errorSSE("busy"))
					return
				}
				_, _ = io.WriteString(writer, "event: response.created\ndata: {\"response\":{\"id\":\"resp_backup\"}}\n\n")
				_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_backup", "recovered")))
			})
			primary := addGatewayAccount(t, accounts, "primary@example.com", "primary")
			secondary := addGatewayAccount(t, accounts, "secondary@example.com", "secondary")
			backup := addGatewayAccount(t, accounts, "backup@example.com", "backup")
			input := ProxyInput{SessionID: "same-session", Selection: pool.Selection{Accounts: []string{primary, secondary, backup}, Strategy: pool.StrategyFillFirst}}
			recorder := httptest.NewRecorder()
			if endpoint == "chat" {
				input.Body = []byte(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hello"}]}`)
				service.ProxyChatCompletions(t.Context(), recorder, input)
			} else {
				input.Body = []byte(`{"model":"gpt-5","stream":true,"input":"hello"}`)
				service.ProxyResponses(t.Context(), recorder, input)
			}
			body := recorder.Body.String()
			if hits.Load() != 3 || recorder.Header().Get("Content-Type") != "text/event-stream" || strings.Count(body, "recovered") != 1 {
				t.Fatalf("hits=%d, body=%s", hits.Load(), body)
			}
			if strings.Contains(body, "quota exhausted") || strings.Contains(body, "discard") || strings.Contains(body, "busy") {
				t.Fatalf("failed account leaked into the successful response: %s", body)
			}
		})
	}
}

func TestQuotaFailoverAfterEmptyStreamEvents(test *testing.T) {
	const prelude = `event: response.created
data: {"response":{"id":"resp_discard"}}

data: {"type":"response.output_item.added","item":{"type":"reasoning","id":"rs_discard","summary":[]}}

data: {"type":"response.output_item.added","item":{"type":"message","id":"msg_discard","content":[]}}

data: {"type":"response.content_part.added","part":{"type":"output_text","text":""}}

`
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		if request.Header.Get("Authorization") == "Bearer primary" {
			_, _ = io.WriteString(writer, prelude+failedSSE("subscription_sharing_usage_limit_exceeded", "usage limit reached"))
			return
		}
		_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_backup", "recovered")))
	})
	primary := addGatewayAccount(test, accounts, "primary@example.com", "primary")
	backup := addGatewayAccount(test, accounts, "backup@example.com", "backup")
	input := ProxyInput{
		Body: []byte(`{"model":"gpt-5","input":"hello","stream":true}`), SessionID: "session", KeyID: "key",
		Selection: pool.Selection{Accounts: []string{primary, backup}, Strategy: pool.StrategyFillFirst},
	}
	recorder := httptest.NewRecorder()
	service.ProxyResponses(test.Context(), recorder, input)
	body := recorder.Body.String()
	if strings.Contains(body, "discard") || strings.Contains(body, "usage limit") || strings.Count(body, "recovered") != 1 {
		test.Fatalf("expected only the successful account's stream, got %s", body)
	}
	failed, _ := accounts.Get(primary)
	succeeded, _ := accounts.Get(backup)
	if failed.Stats.QuotaFailures != 1 || !failed.UpstreamCooldownUntil.After(time.Now()) || succeeded.Stats.Successes != 1 {
		test.Fatalf("quota failures=%d cooldown=%v backup successes=%d", failed.Stats.QuotaFailures, failed.UpstreamCooldownUntil, succeeded.Stats.Successes)
	}
}

func TestQuotaAfterOutputNeverReplays(test *testing.T) {
	for _, output := range []string{
		`{"type":"response.output_text.delta","delta":"partial"}`,
		`{"type":"response.output_item.added","item":{"type":"function_call","name":"lookup","call_id":"call_partial"}}`,
		`{"type":"response.output_item.added","item":{"type":"message","content":[{"type":"output_text","text":"partial"}]}}`,
	} {
		var hits atomic.Int32
		service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(writer, "data: "+output+"\n\n"+failedSSE("usage_limit_reached", "quota exhausted"))
		})
		addGatewayAccount(test, accounts, "primary@example.com", "primary")
		addGatewayAccount(test, accounts, "backup@example.com", "backup")
		recorder := httptest.NewRecorder()
		service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello","stream":true}`)})
		body := recorder.Body.String()
		if hits.Load() != 1 || !strings.Contains(body, output) || !strings.Contains(body, "response.failed") {
			test.Fatalf("hits=%d body=%s", hits.Load(), body)
		}
	}
}

func TestInBandAuthRefreshThenFailover(t *testing.T) {
	var hits, refreshes atomic.Int32
	service, accounts, _ := newGatewayHarness(t, func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		hits.Add(1)
		if request.Header.Get("Authorization") == "Bearer backup" {
			_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_backup", "recovered")))
			return
		}
		_, _ = io.WriteString(writer, failedSSE("invalid_api_key", "revoked"))
	})
	service.Refresh = func(context.Context, pool.AccountSnapshot) (oauth.TokenSet, error) {
		refreshes.Add(1)
		return oauth.TokenSet{AccessToken: "rotated", RefreshToken: "new-refresh", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	primary := addGatewayAccount(t, accounts, "primary@example.com", "primary")
	backup := addGatewayAccount(t, accounts, "backup@example.com", "backup")
	service.RetryBudget = 2
	recorder := httptest.NewRecorder()
	service.ProxyResponses(t.Context(), recorder, ProxyInput{
		Body:      []byte(`{"model":"gpt-5","input":"hello"}`),
		Selection: pool.Selection{Accounts: []string{primary, backup}, Strategy: pool.StrategyFillFirst},
	})
	failed, _ := accounts.Get(primary)
	if hits.Load() != 3 || refreshes.Load() != 1 || !failed.UpstreamCooldownUntil.After(time.Now()) || !strings.Contains(recorder.Body.String(), "resp_backup") {
		t.Fatalf("hits=%d refreshes=%d cooldown=%v response=%s", hits.Load(), refreshes.Load(), failed.UpstreamCooldownUntil, recorder.Body.String())
	}
}

func TestRetryAfterUsesFirstRecoveryWithinSelection(t *testing.T) {
	service, accounts, _ := newGatewayHarness(t, func(writer http.ResponseWriter, request *http.Request) {
		delay := "600"
		if request.Header.Get("Authorization") == "Bearer primary" {
			delay = "120"
		}
		writer.Header().Set("Retry-After", delay)
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(writer, `{"error":{"message":"quota exhausted"}}`)
	})
	primary := addGatewayAccount(t, accounts, "primary@example.com", "primary")
	backup := addGatewayAccount(t, accounts, "backup@example.com", "backup")
	addGatewayAccount(t, accounts, "outside@example.com", "outside")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(t.Context(), recorder, ProxyInput{
		Body:      []byte(`{"model":"gpt-5","input":"hello"}`),
		Selection: pool.Selection{Accounts: []string{primary, backup}, Strategy: pool.StrategyFillFirst},
	})
	if delay := recorder.Header().Get("Retry-After"); recorder.Code != http.StatusTooManyRequests || delay != "120" {
		t.Fatalf("status=%d Retry-After=%s", recorder.Code, delay)
	}
}

func TestQuotaFailoverSkipsTriedAccountsWithinScope(test *testing.T) {
	var hits atomic.Int32
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		hit := hits.Add(1)
		if hit > 2 || request.Header.Get("Authorization") == "Bearer outside" {
			test.Errorf("unexpected attempt %d on %s", hit, request.Header.Get("Authorization"))
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Header().Set("Retry-After", "1")
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(writer, `{"error":{"code":"usage_limit_reached"}}`)
	})
	service.now = func() time.Time { return time.Now().Add(-2 * time.Second) }
	primary := addGatewayAccount(test, accounts, "primary@example.com", "primary")
	backup := addGatewayAccount(test, accounts, "backup@example.com", "backup")
	addGatewayAccount(test, accounts, "outside@example.com", "outside")
	recorder := httptest.NewRecorder()
	service.ProxyChatCompletions(test.Context(), recorder, ProxyInput{
		Body:      []byte(`{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`),
		Selection: pool.Selection{Accounts: []string{primary, backup}, Strategy: pool.StrategyFillFirst},
	})
	second, _ := accounts.Get(backup)
	if recorder.Code != http.StatusTooManyRequests || hits.Load() != 2 || second.Stats.QuotaFailures != 1 {
		test.Fatalf("status=%d attempts=%d backup quota failures=%d", recorder.Code, hits.Load(), second.Stats.QuotaFailures)
	}
}

func TestTransientFailuresStillRespectRetryBudget(test *testing.T) {
	var hits atomic.Int32
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		writer.WriteHeader(http.StatusServiceUnavailable)
	})
	service.RetryBudget = 1
	addGatewayAccount(test, accounts, "primary@example.com", "primary")
	addGatewayAccount(test, accounts, "backup@example.com", "backup")
	recorder := httptest.NewRecorder()
	service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello"}`)})
	if recorder.Code != http.StatusServiceUnavailable || hits.Load() != 1 {
		test.Fatalf("status=%d attempts=%d", recorder.Code, hits.Load())
	}
}

func TestAccountFailuresDoNotExhaustTransportBudget(test *testing.T) {
	for _, sample := range []struct {
		name     string
		tokens   []string
		status   int
		contains string
	}{
		{"mixed success", []string{"auth", "disabled", "quota", "healthy"}, 200, "recovered"},
		{"auth exhausted", []string{"auth"}, 503, "no_available_account"},
		{"disabled exhausted", []string{"disabled"}, 503, "no_available_account"},
		{"quota then auth", []string{"quota", "auth"}, 429, "usage_limit_reached"},
		{"disabled then quota", []string{"disabled", "quota"}, 429, "usage_limit_reached"},
	} {
		test.Run(sample.name, func(test *testing.T) {
			service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
				switch request.Header.Get("Authorization") {
				case "Bearer auth", "Bearer refreshed":
					writer.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(writer, `{"error":{"message":"private account failure"}}`)
				case "Bearer disabled":
					writer.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(writer, `{"error":{"code":"account_deactivated","message":"private account failure"}}`)
				case "Bearer quota":
					writer.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(writer, `{"error":{"code":"usage_limit_reached","retry_after":45}}`)
				case "Bearer healthy":
					_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_ok", "recovered")))
				default:
					test.Error("request escaped key scope")
				}
			})
			service.RetryBudget = 1
			service.Refresh = func(context.Context, pool.AccountSnapshot) (oauth.TokenSet, error) {
				return oauth.TokenSet{AccessToken: "refreshed", RefreshToken: "rotated", ExpiresAt: time.Now().Add(time.Hour)}, nil
			}
			addGatewayAccount(test, accounts, "outside@example.com", "outside")
			selection := pool.Selection{Strategy: pool.StrategyFillFirst}
			for _, token := range sample.tokens {
				selection.Accounts = append(selection.Accounts, addGatewayAccount(test, accounts, token+"@example.com", token))
			}
			recorder := httptest.NewRecorder()
			service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"input":"hello","model":"gpt-5"}`), Selection: selection})
			body := recorder.Body.String()
			if recorder.Code != sample.status || !strings.Contains(body, sample.contains) || strings.Contains(body, "private account failure") {
				test.Fatalf("status=%d body=%s", recorder.Code, body)
			}
			if delay := recorder.Header().Get("Retry-After"); (delay == "") != (sample.status == 200) || sample.status == 429 && delay != "45" {
				test.Fatalf("unexpected Retry-After %q", delay)
			}
		})
	}
}

func TestFailedProactiveRefreshMovesToNextAccount(test *testing.T) {
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer backup" {
			test.Error("upstream received an expired credential")
		}
		_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_backup", "recovered")))
	})
	primary, err := accounts.UpsertOAuth(oauth.Completion{ClientID: "test", Token: oauth.TokenSet{
		Email: "expired@example.com", AccessToken: "expired", RefreshToken: "expired", ExpiresAt: time.Now().Add(time.Minute),
	}})
	if err != nil {
		test.Fatal(err)
	}
	backup := addGatewayAccount(test, accounts, "backup@example.com", "backup")
	var refreshes atomic.Int32
	service.Refresh = func(context.Context, pool.AccountSnapshot) (oauth.TokenSet, error) {
		refreshes.Add(1)
		return oauth.TokenSet{}, &oauth.TerminalError{Status: 401, Code: "invalid_grant"}
	}
	service.RetryBudget = 1
	service.KeepAliveInterval = time.Second
	recorder := httptest.NewRecorder()
	service.ProxyResponses(test.Context(), recorder, ProxyInput{
		Body:      []byte(`{"model":"gpt-5","input":"hello","stream":true}`),
		Selection: pool.Selection{Accounts: []string{primary, backup}, Strategy: pool.StrategyFillFirst},
	})
	if refreshes.Load() != 1 || !strings.Contains(recorder.Body.String(), "resp_backup") {
		test.Fatalf("refreshes=%d body=%s", refreshes.Load(), recorder.Body.String())
	}
}

func TestHeartbeatWhileOpeningUpstream(test *testing.T) {
	synctest.Test(test, func(test *testing.T) {
		accounts, err := pool.Open(test.TempDir() + "/state.json")
		if err != nil {
			test.Fatal(err)
		}
		defer func() { _ = accounts.Close() }()
		for _, name := range []string{"first", "second"} {
			_, err := accounts.UpsertOAuth(oauth.Completion{ClientID: "test", Token: oauth.TokenSet{
				Email: name + "@example.com", AccessToken: name, RefreshToken: name, ExpiresAt: time.Now().Add(time.Minute),
			}})
			if err != nil {
				test.Fatal(err)
			}
		}
		var refreshes atomic.Int32
		service := NewService(accounts, nil, func(context.Context, pool.AccountSnapshot) (oauth.TokenSet, error) {
			refreshes.Add(1)
			time.Sleep(19 * time.Second)
			return oauth.TokenSet{}, &oauth.TerminalError{Status: 401, Code: "invalid_grant"}
		}, 3, time.Minute)
		service.KeepAliveInterval = time.Second
		recorder := httptest.NewRecorder()
		service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"input":"slow","stream":true}`)})
		body := recorder.Body.String()
		if refreshes.Load() != 2 || strings.Count(body, ": keep-alive") < 2 || strings.Count(body, "event: error") != 1 || !strings.Contains(body, "no_available_account") || strings.Contains(body, "invalid_grant") {
			test.Fatalf("refreshes=%d body=%s", refreshes.Load(), body)
		}
	})
}

type heartbeatRecorder struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (recorder *heartbeatRecorder) Flush() {
	recorder.ResponseRecorder.Flush()
	recorder.onFlush()
}

func TestGenerationAfterHeartbeat(test *testing.T) {
	for _, sample := range []struct {
		name, endpoint string
		status         int
		payload        string
		backup         bool
		wantCode       string
	}{
		{"quota failover", "responses", 429, `{"error":{"code":"usage_limit_reached"}}`, true, ""},
		{"transient failover", "chat", 503, `{"error":{"code":"overloaded"}}`, true, ""},
		{"auth refresh", "responses", 401, `{"error":{"code":"invalid_api_key"}}`, false, ""},
		{"late quota event", "chat", 200, failedSSE("usage_limit_reached", "quota exhausted"), true, ""},
		{"late quota event", "responses", 200, failedSSE("usage_limit_reached", "quota exhausted"), true, ""},
		{"early EOF", "responses", 200, "", true, ""},
		{"client error", "responses", 400, `{
			"error": {"code":"context_length_exceeded","message":"too long","param":"input"}
		}`, true, "context_length_exceeded"},
		{"quota exhausted", "chat", 429, `{"error":{"code":"usage_limit_reached","retry_after":60}}`, false, "usage_limit_reached"},
		{"nested quota", "responses", 403, `{"detail":{"code":"usage_limit_reached"}}`, false, "usage_limit_reached"},
		{"blocked", "responses", 403, `{"error":{"code":"account_deactivated","message":"private"}}`, false, "no_available_account"},
	} {
		test.Run(sample.name+" "+sample.endpoint, func(test *testing.T) {
			flushed := make(chan struct{})
			recorder := &heartbeatRecorder{httptest.NewRecorder(), sync.OnceFunc(func() { close(flushed) })}
			var hits, refreshes atomic.Int32
			service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
				if hits.Add(1) == 1 {
					if sample.status == http.StatusOK {
						_, _ = io.WriteString(writer, "event: response.created\ndata: {\"response\":{\"id\":\"resp_discard\"}}\n\n")
						writer.(http.Flusher).Flush()
					}
					select {
					case <-flushed:
					case <-time.After(time.Second):
						test.Error("no heartbeat while waiting for upstream")
					}
					if sample.status != http.StatusOK {
						writer.WriteHeader(sample.status)
					}
					_, _ = io.WriteString(writer, sample.payload)
					return
				}
				want := "Bearer backup"
				if sample.status == http.StatusUnauthorized {
					want = "Bearer renewed"
				}
				if request.Header.Get("Authorization") != want {
					test.Error("unexpected account on retry")
				}
				_, _ = io.WriteString(writer, finalSSE(simpleResponse("resp_success", "recovered")))
			})
			service.KeepAliveInterval = 5 * time.Millisecond
			service.Refresh = func(context.Context, pool.AccountSnapshot) (oauth.TokenSet, error) {
				refreshes.Add(1)
				return oauth.TokenSet{AccessToken: "renewed", RefreshToken: "rotated", ExpiresAt: time.Now().Add(time.Hour)}, nil
			}
			primary := addGatewayAccount(test, accounts, "primary@example.com", "primary")
			selection := pool.Selection{Accounts: []string{primary}, Strategy: pool.StrategyFillFirst}
			if sample.backup {
				selection.Accounts = append(selection.Accounts, addGatewayAccount(test, accounts, "backup@example.com", "backup"))
			}
			input := ProxyInput{Selection: selection}
			if sample.endpoint == "chat" {
				input.Body = []byte(`{"stream":true,"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`)
				service.ProxyChatCompletions(test.Context(), recorder, input)
			} else {
				input.Body = []byte(`{"stream":true,"model":"gpt-5","input":"hello"}`)
				service.ProxyResponses(test.Context(), recorder, input)
			}
			body := recorder.Body.String()
			if !strings.HasPrefix(body, ": keep-alive\n\n") || strings.Contains(body, "discard") || strings.Contains(body, "private") || recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "text/event-stream" {
				test.Fatalf("unexpected stream: %s", body)
			}
			if sample.wantCode == "" {
				if hits.Load() != 2 || !strings.Contains(body, "recovered") || strings.Contains(body, "event: error") || strings.Contains(body, "response.failed") {
					test.Fatalf("hits=%d body=%s", hits.Load(), body)
				}
				if sample.status == http.StatusUnauthorized && refreshes.Load() != 1 {
					test.Fatalf("refreshes=%d", refreshes.Load())
				}
				return
			}
			if hits.Load() != 1 {
				test.Fatalf("unexpected retry for terminal error %s", sample.wantCode)
			}
			checkHeartbeatError(test, body, sample.wantCode)
		})
	}
}

func checkHeartbeatError(test *testing.T, body, wantCode string) {
	test.Helper()
	scanner := upstream.NewSSEScanner(strings.NewReader(body))
	event, err := scanner.Next()
	var data struct {
		Code, Message, Param string
		Error                struct{ Code string }
		Status               int
		RetryAfter           int `json:"retry_after"`
	}
	if err != nil || event.Name != "error" || json.Unmarshal([]byte(event.Data), &data) != nil || data.Code != wantCode || data.Error.Code != wantCode {
		test.Fatalf("expected %s error, got %s", wantCode, body)
	}
	if _, err := scanner.Next(); !errors.Is(err, io.EOF) {
		test.Fatalf("unexpected event after terminal error: %s", body)
	}
	wantStatus := map[string]int{"context_length_exceeded": 400, "usage_limit_reached": 429, "no_available_account": 503}[wantCode]
	if data.Status != wantStatus || (data.RetryAfter > 0) != (wantStatus != 400) {
		test.Fatalf("unexpected status or retry delay: %s", body)
	}
	if wantCode == "context_length_exceeded" && (data.Message != "too long" || data.Param != "input") {
		test.Fatalf("client error lost details: %s", body)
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
