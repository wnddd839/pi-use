package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"pi-codex/internal/upstream"
)

const perWriteDeadline = 30 * time.Second

type streamWriter struct {
	*statusWriter
	writeErr error
}

func (writer *streamWriter) Write(data []byte) (int, error) {
	if writer.status == 0 {
		writeSSEHeaders(writer)
	}
	written, err := writer.statusWriter.Write(data)
	writer.writeErr = err
	return written, err
}

func pendingStream(writer http.ResponseWriter) bool {
	stream, ok := writer.(*streamWriter)
	return ok && stream.status == 0
}

type sseReadResult struct {
	event upstream.SSEEvent
	err   error
}

func pumpSSE(body io.ReadCloser) (<-chan sseReadResult, func()) {
	results := make(chan sseReadResult, 32)
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			_ = body.Close()
		})
	}
	go func() {
		scanner := upstream.NewSSEScanner(body)
		for {
			event, err := scanner.Next()
			if err != nil {
				select {
				case results <- sseReadResult{err: err}:
				case <-done:
				}
				return
			}
			select {
			case results <- sseReadResult{event: event}:
			case <-done:
				return
			}
		}
	}()
	return results, stop
}

func flushWriter(w http.ResponseWriter) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return errors.New("gateway: response writer does not support flushing")
	}
	flusher.Flush()
	return nil
}

func writeWithDeadline(w http.ResponseWriter, data []byte) error {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(perWriteDeadline))
	if _, err := w.Write(data); err != nil {
		return err
	}
	return flushWriter(w)
}

func writeKeepAlive(w http.ResponseWriter) error {
	return writeWithDeadline(w, []byte(": keep-alive\n\n"))
}

func writeSSEJSON(w http.ResponseWriter, payload []byte) error {
	frame := make([]byte, 0, len(payload)+8)
	frame = append(frame, "data: "...)
	frame = append(frame, payload...)
	frame = append(frame, "\n\n"...)
	return writeWithDeadline(w, frame)
}

func writeSSEError(w http.ResponseWriter, payload []byte) error {
	frame := make([]byte, 0, len(payload)+16)
	frame = append(frame, "event: error\n"...)
	frame = append(frame, "data: "...)
	frame = append(frame, payload...)
	frame = append(frame, "\n\n"...)
	return writeWithDeadline(w, frame)
}

func eventType(event upstream.SSEEvent) string {
	if event.Name != "" {
		return event.Name
	}
	var data map[string]any
	if json.Unmarshal([]byte(event.Data), &data) == nil {
		if value, ok := data["type"].(string); ok {
			return value
		}
	}
	return ""
}

func terminalResponseEvent(event upstream.SSEEvent) bool {
	switch eventType(event) {
	case "response.completed", "response.incomplete", "response.failed", "error":
		return true
	default:
		return false
	}
}

func responseFromTerminal(event upstream.SSEEvent) map[string]any {
	var data map[string]any
	if json.Unmarshal([]byte(event.Data), &data) != nil {
		return nil
	}
	response, _ := data["response"].(map[string]any)
	return response
}

func failureFromTerminal(event upstream.SSEEvent) *upstream.Error {
	switch eventType(event) {
	case "response.failed", "error":
		return upstream.InBandError(eventType(event), []byte(event.Data))
	default:
		return nil
	}
}

type idleTimer struct {
	timer *time.Timer
	ch    <-chan time.Time
}

func newIdleTimer(timeout time.Duration) *idleTimer {
	if timeout <= 0 {
		return &idleTimer{}
	}
	timer := time.NewTimer(timeout)
	return &idleTimer{timer: timer, ch: timer.C}
}

func (t *idleTimer) Reset(timeout time.Duration) {
	if t == nil || t.timer == nil {
		return
	}
	if !t.timer.Stop() {
		select {
		case <-t.timer.C:
		default:
		}
	}
	t.timer.Reset(timeout)
	t.ch = t.timer.C
}

func (t *idleTimer) Stop() {
	if t != nil && t.timer != nil {
		t.timer.Stop()
	}
}

// StreamOutcome describes the terminal upstream event after committed streaming.
type StreamOutcome struct {
	Response     map[string]any
	TerminalType string
	Failure      *upstream.Error
}

// StreamResponsesPassThrough preserves the legacy error-only signature.
func StreamResponsesPassThrough(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive time.Duration) error {
	_, err := StreamResponsesPassThroughOutcome(ctx, w, body, keepAlive, 0)
	return err
}

// StreamResponsesPassThroughOutcome forwards canonical Responses SSE events,
// including in-band failure events, and reports their terminal meaning.
func StreamResponsesPassThroughOutcome(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive, upstreamIdle time.Duration) (StreamOutcome, error) {
	defer body.Close()
	events, stop := pumpSSE(body)
	defer stop()
	var ticker *time.Ticker
	var ticks <-chan time.Time
	if keepAlive > 0 {
		ticker = time.NewTicker(keepAlive)
		ticks = ticker.C
		defer ticker.Stop()
	}
	idle := newIdleTimer(upstreamIdle)
	defer idle.Stop()
	textSent := false
	// Keep the response ID private until this attempt produces output. Bound
	// the delay by the first heartbeat and the memory by the prelude size.
	const maxPrelude = 256 << 10
	var prelude []byte
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return StreamOutcome{}, errors.New("gateway: upstream stream ended before a terminal response event")
				}
				return StreamOutcome{}, result.err
			}
			idle.Reset(upstreamIdle)
			if pendingStream(w) {
				if failure := failureFromTerminal(result.event); failure != nil {
					return StreamOutcome{Failure: failure}, nil
				}
				switch eventType(result.event) {
				case "response.created", "response.queued", "response.in_progress":
					frame := result.event.Format()
					if len(prelude)+len(frame) <= maxPrelude {
						prelude = append(prelude, frame...)
						continue
					}
				}
			}
			if len(prelude) > 0 {
				if err := writeWithDeadline(w, prelude); err != nil {
					return StreamOutcome{}, err
				}
				prelude = nil
			}
			if err := writeWithDeadline(w, result.event.Format()); err != nil {
				return StreamOutcome{}, err
			}
			if !textSent && hasTextDelta(result.event) {
				traceFrom(ctx).markFirstToken()
				textSent = true
			}
			if terminalResponseEvent(result.event) {
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event), Failure: failureFromTerminal(result.event)}, nil
			}
		case <-ticks:
			if len(prelude) > 0 {
				if err := writeWithDeadline(w, prelude); err != nil {
					return StreamOutcome{}, err
				}
				prelude = nil
				continue
			}
			if err := writeKeepAlive(w); err != nil {
				return StreamOutcome{}, err
			}
		case <-idle.ch:
			stop()
			return StreamOutcome{}, errors.New("gateway: upstream SSE idle timeout")
		case <-ctx.Done():
			return StreamOutcome{}, ctx.Err()
		}
	}
}

// StreamChatCompletion preserves the legacy error-only signature.
func StreamChatCompletion(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive time.Duration) error {
	_, err := StreamChatCompletionOutcome(ctx, w, body, keepAlive, 0, true)
	return err
}

// StreamChatCompletionOutcome converts Responses SSE into chat chunks. Failed
// upstream terminal events surface as an SSE error frame and never emit [DONE].
func StreamChatCompletionOutcome(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive, upstreamIdle time.Duration, includeUsage bool) (StreamOutcome, error) {
	defer body.Close()
	events, stop := pumpSSE(body)
	defer stop()
	translator := NewChatStreamTranslator(includeUsage)
	var ticker *time.Ticker
	var ticks <-chan time.Time
	if keepAlive > 0 {
		ticker = time.NewTicker(keepAlive)
		ticks = ticker.C
		defer ticker.Stop()
	}
	idle := newIdleTimer(upstreamIdle)
	defer idle.Stop()
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return StreamOutcome{}, errors.New("gateway: upstream stream ended before a terminal response event")
				}
				return StreamOutcome{}, result.err
			}
			idle.Reset(upstreamIdle)
			if failure := failureFromTerminal(result.event); failure != nil {
				if pendingStream(w) {
					return StreamOutcome{Failure: failure}, nil
				}
				if err := writeSSEError(w, failure.Body); err != nil {
					return StreamOutcome{}, err
				}
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event), Failure: failure}, nil
			}
			textSent := translator.textSeen
			chunks, err := translator.Handle(result.event)
			if err != nil {
				return StreamOutcome{}, err
			}
			for _, chunk := range chunks {
				if err := writeSSEJSON(w, chunk); err != nil {
					return StreamOutcome{}, err
				}
			}
			if !textSent && translator.textSeen {
				traceFrom(ctx).markFirstToken()
			}
			if terminalResponseEvent(result.event) {
				if err := writeWithDeadline(w, []byte("data: [DONE]\n\n")); err != nil {
					return StreamOutcome{}, err
				}
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event)}, nil
			}
		case <-ticks:
			if err := writeKeepAlive(w); err != nil {
				return StreamOutcome{}, err
			}
		case <-idle.ch:
			stop()
			return StreamOutcome{}, errors.New("gateway: upstream SSE idle timeout")
		case <-ctx.Done():
			return StreamOutcome{}, ctx.Err()
		}
	}
}

// AggregateResult is the terminal object of a forced-streaming Responses call.
type AggregateResult struct {
	Response     map[string]any
	TerminalType string
	Failure      *upstream.Error
}

// AggregateResponsesStream reads until a terminal response or in-band error event.
func AggregateResponsesStream(ctx context.Context, body io.ReadCloser) (AggregateResult, error) {
	return AggregateResponsesStreamWithIdle(ctx, body, 0)
}

// AggregateResponsesStreamWithIdle is AggregateResponsesStream with an idle watchdog.
func AggregateResponsesStreamWithIdle(ctx context.Context, body io.ReadCloser, upstreamIdle time.Duration) (AggregateResult, error) {
	defer body.Close()
	events, stop := pumpSSE(body)
	defer stop()
	idle := newIdleTimer(upstreamIdle)
	defer idle.Stop()
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return AggregateResult{}, fmt.Errorf("gateway: stream ended before a terminal response event")
				}
				return AggregateResult{}, result.err
			}
			idle.Reset(upstreamIdle)
			if !terminalResponseEvent(result.event) {
				continue
			}
			terminalType := eventType(result.event)
			failure := failureFromTerminal(result.event)
			response := responseFromTerminal(result.event)
			if terminalType == "error" {
				return AggregateResult{TerminalType: terminalType, Failure: failure}, nil
			}
			if response == nil {
				return AggregateResult{}, fmt.Errorf("gateway: terminal SSE event has no response object")
			}
			return AggregateResult{Response: response, TerminalType: terminalType, Failure: failure}, nil
		case <-idle.ch:
			stop()
			return AggregateResult{}, errors.New("gateway: upstream SSE idle timeout")
		case <-ctx.Done():
			return AggregateResult{}, ctx.Err()
		}
	}
}
