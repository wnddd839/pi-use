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
	"time"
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
