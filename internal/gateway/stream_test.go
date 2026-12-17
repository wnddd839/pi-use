package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pi-codex/internal/upstream"
)

func sseFrame(t *testing.T, event string, data any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return "event: " + event + "\ndata: " + string(raw) + "\n\n"
}

func responseMeta() map[string]any {
	return map[string]any{"id": "resp_1", "created_at": 123, "model": "gpt-5"}
}

func TestStreamChatCompletionTranslatesTextReasoningToolsUsageAndDone(t *testing.T) {
	meta := responseMeta()
	finalResponse := map[string]any{
		"id": "resp_1", "created_at": 123, "model": "gpt-5", "status": "completed", "output": []any{},
		"usage": map[string]any{"input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
	}
	stream := sseFrame(t, "response.created", map[string]any{"type": "response.created", "response": meta}) +
		sseFrame(t, "response.output_text.delta", map[string]any{"type": "response.output_text.delta", "delta": "hel"}) +
		sseFrame(t, "response.reasoning_summary_text.delta", map[string]any{"type": "response.reasoning_summary_text.delta", "delta": "think"}) +
		sseFrame(t, "response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 1, "item": map[string]any{"id": "item_1", "type": "function_call", "call_id": "call_1", "name": "lookup"}}) +
		sseFrame(t, "response.function_call_arguments.delta", map[string]any{"type": "response.function_call_arguments.delta", "output_index": 1, "item_id": "item_1", "delta": `{"q":`}) +
		sseFrame(t, "response.function_call_arguments.done", map[string]any{"type": "response.function_call_arguments.done", "output_index": 1, "item_id": "item_1", "arguments": `{"q":"x"}`}) +
		sseFrame(t, "response.completed", map[string]any{"type": "response.completed", "response": finalResponse})
	recorder := httptest.NewRecorder()
	err := StreamChatCompletion(context.Background(), recorder, io.NopCloser(strings.NewReader(stream)), 0)
	if err != nil {
		t.Fatal(err)
	}
	body := recorder.Body.String()
	if !strings.HasSuffix(strings.TrimSpace(body), "data: [DONE]") {
		t.Fatalf("stream did not terminate with DONE: %q", body)
	}
	var content, reasoning, toolArguments, finishReason, toolName string
	var sawUsage, sawRole bool
	for _, frame := range strings.Split(body, "\n\n") {
		frame = strings.TrimSpace(frame)
		if frame == "" || frame == "data: [DONE]" {
			continue
		}
		if !strings.HasPrefix(frame, "data: ") {
			t.Fatalf("unexpected SSE frame %q", frame)
		}
		var chunk map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(frame, "data: ")), &chunk); err != nil {
			t.Fatalf("chunk is invalid JSON: %v\n%s", err, frame)
		}
		if chunk["usage"] != nil {
			sawUsage = true
		}
		choices, _ := chunk["choices"].([]any)
		if len(choices) == 0 {
			continue
		}
		choice := choices[0].(map[string]any)
		if reason, ok := choice["finish_reason"].(string); ok {
			finishReason = reason
		}
		delta, _ := choice["delta"].(map[string]any)
		if delta["role"] == "assistant" {
			sawRole = true
		}
		if text, ok := delta["content"].(string); ok {
			content += text
		}
		if text, ok := delta["reasoning_content"].(string); ok {
			reasoning += text
		}
		if calls, ok := delta["tool_calls"].([]any); ok {
			for _, raw := range calls {
				call := raw.(map[string]any)
				fn := call["function"].(map[string]any)
				if name, ok := fn["name"].(string); ok {
					toolName = name
				}
				if args, ok := fn["arguments"].(string); ok {
					toolArguments += args
				}
			}
		}
	}
	if !sawRole || content != "hel" || reasoning != "think" || toolName != "lookup" || toolArguments != `{"q":"x"}` || finishReason != "tool_calls" || !sawUsage {
		t.Fatalf("translation incorrect: role=%v content=%q reasoning=%q tool=%q args=%q finish=%q usage=%v\n%s", sawRole, content, reasoning, toolName, toolArguments, finishReason, sawUsage, body)
	}
}

type lockedRecorder struct {
	mu     sync.Mutex
	header http.Header
	body   bytes.Buffer
	code   int
}

func newLockedRecorder() *lockedRecorder {
	return &lockedRecorder{header: make(http.Header), code: 200}
}

func (r *lockedRecorder) Header() http.Header { return r.header }

func (r *lockedRecorder) WriteHeader(code int) {
	r.mu.Lock()
	r.code = code
	r.mu.Unlock()
}

func (r *lockedRecorder) Write(data []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.body.Write(data)
}

func (r *lockedRecorder) Flush() {}

func (r *lockedRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.body.String()
}

func TestStreamResponsesPassThroughFlushesNamedEventsAndKeepsAlive(t *testing.T) {
	reader, writer := io.Pipe()
	recorder := newLockedRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- StreamResponsesPassThrough(ctx, recorder, reader, 15*time.Millisecond)
	}()
	_, _ = writer.Write([]byte(sseFrame(t, "response.created", map[string]any{"type": "response.created", "response": map[string]any{}})))
	deadline := time.Now().Add(time.Second)
	for !strings.Contains(recorder.String(), ": keep-alive") && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !strings.Contains(recorder.String(), ": keep-alive\n\n") {
		cancel()
		t.Fatalf("keep-alive comment missing: %q", recorder.String())
	}
	_, _ = writer.Write([]byte(sseFrame(t, "response.completed", map[string]any{"type": "response.completed", "response": map[string]any{}})))
	_ = writer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		cancel()
		t.Fatal("pass-through did not terminate")
	}
	body := recorder.String()
	if !strings.Contains(body, "event: response.created\n") || !strings.Contains(body, "event: response.completed\n") {
		t.Fatalf("named events were not passed through:\n%s", body)
	}
	cancel()
}

func TestKeepAliveDoesNotCommitPendingQuotaFailure(test *testing.T) {
	for _, endpoint := range []string{"responses", "chat"} {
		test.Run(endpoint, func(test *testing.T) {
			synctest.Test(test, func(test *testing.T) {
				reader, source := io.Pipe()
				go func() {
					defer func() {
						if err := source.Close(); err != nil {
							test.Errorf("close upstream pipe: %v", err)
						}
					}()
					_, _ = io.WriteString(source, "event: response.created\ndata: {\"response\":{\"id\":\"resp_discard\"}}\n\n")
					time.Sleep(3500 * time.Millisecond)
					_, _ = io.WriteString(source, failedSSE("rate_limit_exceeded", "quota exhausted"))
				}()
				recorder := httptest.NewRecorder()
				writer := &streamWriter{statusWriter: &statusWriter{ResponseWriter: recorder}}
				var outcome StreamOutcome
				var err error
				if endpoint == "chat" {
					outcome, err = StreamChatCompletionOutcome(test.Context(), writer, reader, time.Second, time.Minute, true)
				} else {
					outcome, err = StreamResponsesPassThroughOutcome(test.Context(), writer, reader, time.Second, time.Minute)
				}
				if err != nil || outcome.Failure == nil || outcome.Failure.Kind != upstream.KindQuota || !pendingStream(writer) || recorder.Body.String() != strings.Repeat(": keep-alive\n\n", 3) {
					test.Fatalf("failure=%v err=%v status=%d body=%s", outcome.Failure, err, writer.status, recorder.Body.String())
				}
			})
		})
	}
}

func TestDataOnlyQuotaError(test *testing.T) {
	for _, data := range []string{
		`{"error":{"code":"insufficient_quota","message":"Try again later"}}`,
		`{"type":"response.failed","error":{"code":"usage_limit_reached"}}`,
		`{"type":"error","error":{"type":"invalid_request_error","message":"subscription_sharing_usage_limit_exceeded"}}`,
	} {
		stream := io.NopCloser(strings.NewReader("data: " + data + "\n\n"))
		result, err := AggregateResponsesStream(test.Context(), stream)
		if err != nil || result.Failure == nil || result.Failure.Kind != upstream.KindQuota {
			test.Errorf("data=%s failure=%v err=%v", data, result.Failure, err)
		}
	}
}

func TestSlowStreamKeepsPreludePrivateUntilOutput(test *testing.T) {
	for _, endpoint := range []string{"responses", "chat"} {
		test.Run(endpoint, func(test *testing.T) {
			synctest.Test(test, func(test *testing.T) {
				reader, source := io.Pipe()
				recorder := newLockedRecorder()
				writer := &streamWriter{statusWriter: &statusWriter{ResponseWriter: recorder}}
				go func() {
					_, _ = io.WriteString(source, "event: response.created\ndata: {\"response\":{\"id\":\"resp_slow\"}}\n\n")
					for range 4 {
						time.Sleep(5 * time.Second)
						_, _ = io.WriteString(source, "event: ping\ndata: {}\n\n")
					}
					if body := recorder.String(); body != "" {
						test.Errorf("flushed before configured heartbeat: %s", body)
					}
					time.Sleep(11 * time.Second)
					if body := recorder.String(); body != ": keep-alive\n\n" {
						test.Errorf("expected only one comment before output: %s", body)
					}
					_, _ = io.WriteString(source, finalSSE(simpleResponse("resp_slow", "ok")))
					_ = source.Close()
				}()
				var err error
				if endpoint == "responses" {
					err = StreamResponsesPassThrough(test.Context(), writer, reader, 30*time.Second)
				} else {
					err = StreamChatCompletion(test.Context(), writer, reader, 30*time.Second)
				}
				if err != nil || pendingStream(writer) || !strings.Contains(recorder.String(), "ok") {
					test.Fatalf("slow stream err=%v body=%s", err, recorder.String())
				}
				if endpoint == "responses" && !strings.HasPrefix(recorder.String(), ": keep-alive\n\nevent: response.created\n") {
					test.Fatalf("successful prelude was lost or reordered: %s", recorder.String())
				}
			})
		})
	}
}

func TestChatInterruptedAfterOutputSendsError(test *testing.T) {
	for _, idle := range []bool{false, true} {
		synctest.Test(test, func(test *testing.T) {
			reader, source := io.Pipe()
			go func() {
				_, _ = io.WriteString(source, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n")
				if idle {
					<-test.Context().Done()
				}
				_ = source.Close()
			}()
			recorder := httptest.NewRecorder()
			writer := &streamWriter{statusWriter: &statusWriter{ResponseWriter: recorder}}
			_, err := StreamChatCompletionOutcome(test.Context(), writer, reader, 0, time.Second, true)
			body := recorder.Body.String()
			if err == nil || !strings.Contains(body, "partial") || strings.Count(body, "event: error") != 1 || strings.Contains(body, "[DONE]") {
				test.Fatalf("idle=%v err=%v body=%s", idle, err, body)
			}
		})
	}
}

func TestLargePreludeAndEmptyDeltaStayRetryable(test *testing.T) {
	for _, prelude := range []string{
		`data: {"type":"response.output_text.delta","delta":""}` + "\n\n",
		sseFrame(test, "response.created", map[string]any{"response": map[string]any{"instructions": strings.Repeat("x", 300<<10)}}),
	} {
		recorder := httptest.NewRecorder()
		writer := &streamWriter{statusWriter: &statusWriter{ResponseWriter: recorder}}
		stream := io.NopCloser(strings.NewReader(prelude + failedSSE("usage_limit_reached", "quota exhausted")))
		outcome, err := StreamResponsesPassThroughOutcome(test.Context(), writer, stream, 0, time.Minute)
		if err != nil || outcome.Failure == nil || writer.status != 0 || recorder.Body.Len() != 0 {
			test.Errorf("prelude=%d bytes err=%v status=%d forwarded=%d", len(prelude), err, writer.status, recorder.Body.Len())
		}
	}
}

func TestAggregateResponsesStreamReturnsTerminalObject(t *testing.T) {
	stream := sseFrame(t, "response.output_text.delta", map[string]any{"type": "response.output_text.delta", "delta": "x"}) +
		sseFrame(t, "response.completed", map[string]any{"type": "response.completed", "response": map[string]any{"id": "resp_9", "status": "completed", "usage": map[string]any{"input_tokens": 1}}})
	result, err := AggregateResponsesStream(context.Background(), io.NopCloser(strings.NewReader(stream)))
	if err != nil {
		t.Fatal(err)
	}
	if result.TerminalType != "response.completed" || result.Response["id"] != "resp_9" {
		t.Fatalf("unexpected aggregate: %+v", result)
	}
	if _, err := AggregateResponsesStream(context.Background(), io.NopCloser(strings.NewReader(sseFrame(t, "response.created", map[string]any{})))); err == nil {
		t.Fatal("expected missing-terminal error")
	}
}

func TestPassThroughEOFBeforeTerminalIsAnError(t *testing.T) {
	stream := sseFrame(t, "response.output_text.delta", map[string]any{"type": "response.output_text.delta", "delta": "partial"})
	recorder := httptest.NewRecorder()
	err := StreamResponsesPassThrough(context.Background(), recorder, io.NopCloser(strings.NewReader(stream)), 0)
	if err == nil || !strings.Contains(err.Error(), "terminal response event") {
		t.Fatalf("expected missing-terminal error, got %v", err)
	}
	if !strings.Contains(recorder.Body.String(), "response.output_text.delta") {
		t.Fatalf("partial event was not written before the error: %q", recorder.Body.String())
	}
}
