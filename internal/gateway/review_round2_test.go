package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNonStreamSSEErrorFailsOverBeforeCommitForChatAndResponses(t *testing.T) {
	for name, chat := range map[string]bool{"chat": true, "responses": false} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			var firstWasB atomic.Bool
			service, pool, _ := newGatewayHarness(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				if hits.Add(1) == 1 {
					firstWasB.Store(r.Header.Get("Authorization") == "Bearer sse-error-b")
					_, _ = w.Write([]byte(errorSSE("temporary upstream failure")))
					return
				}
				_, _ = w.Write([]byte(finalSSE(simpleResponse("resp_error_failover", "ok"))))
			})
			idA := addGatewayAccount(t, pool, "sse-error-a@example.com", "sse-error-a")
			idB := addGatewayAccount(t, pool, "sse-error-b@example.com", "sse-error-b")

			recorder := httptest.NewRecorder()
			if chat {
				service.ProxyChatCompletions(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`)})
			} else {
				service.ProxyResponses(context.Background(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello"}`)})
			}
			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			if hits.Load() != 2 {
				t.Fatalf("hits=%d, want exactly injected error plus failover success", hits.Load())
			}
			firstID, secondID := idA, idB
			if firstWasB.Load() {
				firstID, secondID = secondID, firstID
			}
			first, ok := pool.Get(firstID)
			if !ok {
				t.Fatal("first attempt account missing")
			}
			if first.Stats.Failures == 0 || first.UpstreamCooldownUntil.IsZero() {
				t.Fatalf("first attempt account was not failed/cooled: stats=%+v cooldown=%v", first.Stats, first.UpstreamCooldownUntil)
			}
			second, ok := pool.Get(secondID)
			if !ok {
				t.Fatal("failover account missing")
			}
			if second.Stats.Successes == 0 {
				t.Fatalf("failover account did not succeed: %+v", second.Stats)
			}
		})
	}
}

func blockingModelsHandler(w http.ResponseWriter, r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(500 * time.Millisecond):
	}
}

func TestTestAccountCancellationDoesNotRecordFailureOrCooldown(t *testing.T) {
	service, pool, _ := newGatewayHarness(t, blockingModelsHandler)
	id := addGatewayAccount(t, pool, "cancel-test@example.com", "cancel-test-access")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.TestAccount(ctx, id) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled TestAccount returned nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TestAccount did not stop after cancellation")
	}
	account, _ := pool.Get(id)
	if account.Stats.Failures != 0 || !account.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("TestAccount cancellation recorded failure/cooldown: %+v", account.Stats)
	}
}

func TestLoadModelsCancellationDoesNotRecordFailureOrCooldown(t *testing.T) {
	service, pool, _ := newGatewayHarness(t, blockingModelsHandler)
	id := addGatewayAccount(t, pool, "cancel-models@example.com", "cancel-models-access")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := service.Models(ctx)
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || (!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
			t.Fatalf("Models cancellation error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Models did not stop after cancellation")
	}
	account, _ := pool.Get(id)
	if account.Stats.Failures != 0 || !account.UpstreamCooldownUntil.IsZero() {
		t.Fatalf("loadModels cancellation recorded failure/cooldown: %+v", account.Stats)
	}
}

type deadlineTestWriter struct {
	header         http.Header
	body           bytes.Buffer
	writeDeadlines atomic.Int32
}

func (w *deadlineTestWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *deadlineTestWriter) Write(data []byte) (int, error) { return w.body.Write(data) }
func (w *deadlineTestWriter) WriteHeader(int)                {}
func (w *deadlineTestWriter) Flush()                         {}
func (w *deadlineTestWriter) SetWriteDeadline(time.Time) error {
	w.writeDeadlines.Add(1)
	return nil
}

func TestResponsesPassThroughUsesPerWriteDeadline(t *testing.T) {
	writer := &deadlineTestWriter{}
	body := io.NopCloser(strings.NewReader(finalSSE(simpleResponse("resp_deadline", "ok"))))
	if _, err := StreamResponsesPassThroughOutcome(context.Background(), writer, body, 0, time.Second); err != nil {
		t.Fatal(err)
	}
	if writer.writeDeadlines.Load() == 0 {
		t.Fatal("native Responses passthrough did not set a per-write deadline")
	}
	if !strings.Contains(writer.body.String(), "response.completed") {
		t.Fatalf("event was not forwarded: %q", writer.body.String())
	}
}
