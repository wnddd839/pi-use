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

const (
	perWriteDeadline = 30 * time.Second
	maxPrelude       = 2 << 20
)

type streamWriter struct {
	*statusWriter
	committed bool
	writeErr  error
	heartbeat <-chan time.Time
}

func (writer *streamWriter) startSSE() {
	if writer.status == 0 {
		writeSSEHeaders(writer)
	}
}

func (writer *streamWriter) Write(data []byte) (int, error) {
	writer.startSSE()
	writer.committed = true
	written, err := writer.statusWriter.Write(data)
	writer.writeErr = err
	return written, err
}

func pendingStream(writer http.ResponseWriter) bool {
	stream, ok := writer.(*streamWriter)
	return ok && !stream.committed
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

func heartbeatTicks(writer http.ResponseWriter, interval time.Duration) (<-chan time.Time, func()) {
	if stream, ok := writer.(*streamWriter); ok && stream.heartbeat != nil {
		return stream.heartbeat, func() {}
	}
	if interval <= 0 {
		return nil, func() {}
	}
	ticker := time.NewTicker(interval)
	return ticker.C, ticker.Stop
}

func writeKeepAlive(w http.ResponseWriter) error {
	comment := []byte(": keep-alive\n\n")
	if stream, ok := w.(*streamWriter); ok {
		stream.startSSE()
		stream.writeErr = writeWithDeadline(stream.statusWriter, comment)
		return stream.writeErr
	}
	return writeWithDeadline(w, comment)
}

func streamInterrupted(ctx context.Context, writer http.ResponseWriter, err error) (StreamOutcome, error) {
	const payload = `{"type":"error","code":"server_error","message":"upstream stream interrupted","error":{"type":"server_error","message":"upstream stream interrupted"}}`
	if !pendingStream(writer) && !callerCancellation(ctx, err) {
		if writeErr := writeSSEError(writer, []byte(payload)); writeErr != nil {
			return StreamOutcome{}, writeErr
		}
	}
	return StreamOutcome{}, err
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
		if value, ok := data["type"].(string); ok && value != "" {
			return value
		}
		if data["error"] != nil {
			return "error"
		}
	}
	return ""
}

func isStreamPrelude(event upstream.SSEEvent) bool {
	switch eventType(event) {
	case "response.created", "response.queued", "response.in_progress", "ping", "keepalive", "rate_limits.updated":
		return true
	case "response.output_text.delta", "response.reasoning.delta", "response.reasoning_text.delta", "response.reasoning_summary_text.delta", "response.refusal.delta", "response.output_refusal.delta":
		var data struct{ Delta *string }
		return json.Unmarshal([]byte(event.Data), &data) == nil && data.Delta != nil && *data.Delta == ""
	case "response.reasoning_summary_text.done":
		var data struct{ Text string }
		return json.Unmarshal([]byte(event.Data), &data) == nil && data.Text == ""
	case "response.output_item.added", "response.output_item.done":
		var data struct {
			Item struct {
				Type             string
				Content, Summary []json.RawMessage
				EncryptedContent string `json:"encrypted_content"`
			}
		}
		if json.Unmarshal([]byte(event.Data), &data) != nil {
			return false
		}
		item := data.Item
		return (item.Type == "message" || item.Type == "reasoning") && emptyStreamParts(item.Content) && emptyStreamParts(item.Summary) && item.EncryptedContent == ""
	case "response.content_part.added", "response.content_part.done", "response.reasoning_summary_part.added", "response.reasoning_summary_part.done":
		var data struct {
			Part struct{ Type, Text, Refusal string }
		}
		if json.Unmarshal([]byte(event.Data), &data) != nil {
			return false
		}
		switch data.Part.Type {
		case "output_text", "summary_text", "reasoning_text", "refusal":
			return data.Part.Text == "" && data.Part.Refusal == ""
		}
	}
	return false
}

func emptyStreamParts(parts []json.RawMessage) bool {
	for _, raw := range parts {
		var part struct{ Type, Text, Refusal string }
		if json.Unmarshal(raw, &part) != nil {
			return false
		}
		switch part.Type {
		case "output_text", "summary_text", "reasoning_text", "refusal":
			if part.Text != "" || part.Refusal != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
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

func collectRateLimits(previous *upstream.RateLimitUpdate, event upstream.SSEEvent) *upstream.RateLimitUpdate {
	if eventType(event) != "rate_limits.updated" {
		return previous
	}
	now := time.Now()
	update := upstream.ParseRateLimitEvent([]byte(event.Data), now)
	return mergeRateLimits(previous, update, now)
}

func mergeRateLimits(previous, update *upstream.RateLimitUpdate, now time.Time) *upstream.RateLimitUpdate {
	if update == nil {
		return previous
	}
	if previous == nil {
		return update
	}
	merge := func(old, next *upstream.RateLimitWindow) *upstream.RateLimitWindow {
		if old == nil || !old.ResetAt.IsZero() && !old.ResetAt.After(now) {
			return next
		}
		if next == nil {
			return old
		}
		if next.LimitWindowSeconds == 0 {
			next.LimitWindowSeconds = old.LimitWindowSeconds
		} else if old.LimitWindowSeconds != 0 && next.LimitWindowSeconds != old.LimitWindowSeconds {
			return next
		}
		if !next.HasUsedPercent {
			next.UsedPercent, next.HasUsedPercent = old.UsedPercent, old.HasUsedPercent
		}
		if next.ResetAt.IsZero() {
			next.ResetAt, next.ResetAfterSeconds = old.ResetAt, old.ResetAfterSeconds
		}
		return next
	}
	update.Primary = merge(previous.Primary, update.Primary)
	update.Secondary = merge(previous.Secondary, update.Secondary)
	return update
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
	RateLimit    *upstream.RateLimitUpdate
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
	ticks, stopHeartbeat := heartbeatTicks(w, keepAlive)
	defer stopHeartbeat()
	idle := newIdleTimer(upstreamIdle)
	defer idle.Stop()
	textSent := false
	var prelude []byte
	var liveRateLimit *upstream.RateLimitUpdate
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					result.err = errors.New("gateway: upstream stream ended before a terminal response event")
				}
				outcome, err := streamInterrupted(ctx, w, result.err)
				outcome.RateLimit = liveRateLimit
				return outcome, err
			}
			idle.Reset(upstreamIdle)
			liveRateLimit = collectRateLimits(liveRateLimit, result.event)
			if pendingStream(w) {
				if failure := failureFromTerminal(result.event); failure != nil {
					return StreamOutcome{Failure: failure, RateLimit: liveRateLimit}, nil
				}
				if isStreamPrelude(result.event) {
					frame := result.event.Format()
					if len(prelude)+len(frame) <= maxPrelude {
						prelude = append(prelude, frame...)
						continue
					}
				}
			}
			if len(prelude) > 0 {
				if err := writeWithDeadline(w, prelude); err != nil {
					return StreamOutcome{RateLimit: liveRateLimit}, err
				}
				prelude = nil
			}
			if err := writeWithDeadline(w, result.event.Format()); err != nil {
				return StreamOutcome{RateLimit: liveRateLimit}, err
			}
			if !textSent && hasTextDelta(result.event) {
				traceFrom(ctx).markFirstToken()
				textSent = true
			}
			if terminalResponseEvent(result.event) {
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event), Failure: failureFromTerminal(result.event), RateLimit: liveRateLimit}, nil
			}
		case <-ticks:
			if err := writeKeepAlive(w); err != nil {
				return StreamOutcome{RateLimit: liveRateLimit}, err
			}
		case <-idle.ch:
			stop()
			outcome, err := streamInterrupted(ctx, w, errors.New("gateway: upstream SSE idle timeout"))
			outcome.RateLimit = liveRateLimit
			return outcome, err
		case <-ctx.Done():
			return StreamOutcome{RateLimit: liveRateLimit}, ctx.Err()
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
	ticks, stopHeartbeat := heartbeatTicks(w, keepAlive)
	defer stopHeartbeat()
	idle := newIdleTimer(upstreamIdle)
	defer idle.Stop()
	var liveRateLimit *upstream.RateLimitUpdate
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					result.err = errors.New("gateway: upstream stream ended before a terminal response event")
				}
				outcome, err := streamInterrupted(ctx, w, result.err)
				outcome.RateLimit = liveRateLimit
				return outcome, err
			}
			idle.Reset(upstreamIdle)
			liveRateLimit = collectRateLimits(liveRateLimit, result.event)
			if failure := failureFromTerminal(result.event); failure != nil {
				if pendingStream(w) {
					return StreamOutcome{Failure: failure, RateLimit: liveRateLimit}, nil
				}
				if err := writeSSEError(w, failure.Body); err != nil {
					return StreamOutcome{RateLimit: liveRateLimit}, err
				}
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event), Failure: failure, RateLimit: liveRateLimit}, nil
			}
			textSent := translator.textSeen
			chunks, err := translator.Handle(result.event)
			if err != nil {
				outcome, ierr := streamInterrupted(ctx, w, err)
				outcome.RateLimit = liveRateLimit
				return outcome, ierr
			}
			for _, chunk := range chunks {
				if err := writeSSEJSON(w, chunk); err != nil {
					return StreamOutcome{RateLimit: liveRateLimit}, err
				}
			}
			if !textSent && translator.textSeen {
				traceFrom(ctx).markFirstToken()
			}
			if terminalResponseEvent(result.event) {
				if err := writeWithDeadline(w, []byte("data: [DONE]\n\n")); err != nil {
					return StreamOutcome{RateLimit: liveRateLimit}, err
				}
				return StreamOutcome{Response: responseFromTerminal(result.event), TerminalType: eventType(result.event), RateLimit: liveRateLimit}, nil
			}
		case <-ticks:
			if err := writeKeepAlive(w); err != nil {
				return StreamOutcome{RateLimit: liveRateLimit}, err
			}
		case <-idle.ch:
			stop()
			outcome, err := streamInterrupted(ctx, w, errors.New("gateway: upstream SSE idle timeout"))
			outcome.RateLimit = liveRateLimit
			return outcome, err
		case <-ctx.Done():
			return StreamOutcome{RateLimit: liveRateLimit}, ctx.Err()
		}
	}
}

// AggregateResult is the terminal object of a forced-streaming Responses call.
type AggregateResult struct {
	Response     map[string]any
	TerminalType string
	Failure      *upstream.Error
	RateLimit    *upstream.RateLimitUpdate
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
	var liveRateLimit *upstream.RateLimitUpdate
	for {
		select {
		case result := <-events:
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return AggregateResult{RateLimit: liveRateLimit}, fmt.Errorf("gateway: stream ended before a terminal response event")
				}
				return AggregateResult{RateLimit: liveRateLimit}, result.err
			}
			idle.Reset(upstreamIdle)
			liveRateLimit = collectRateLimits(liveRateLimit, result.event)
			if !terminalResponseEvent(result.event) {
				continue
			}
			terminalType := eventType(result.event)
			failure := failureFromTerminal(result.event)
			response := responseFromTerminal(result.event)
			if response == nil && failure == nil {
				return AggregateResult{RateLimit: liveRateLimit}, fmt.Errorf("gateway: terminal SSE event has no response object")
			}
			return AggregateResult{Response: response, TerminalType: terminalType, Failure: failure, RateLimit: liveRateLimit}, nil
		case <-idle.ch:
			stop()
			return AggregateResult{RateLimit: liveRateLimit}, errors.New("gateway: upstream SSE idle timeout")
		case <-ctx.Done():
			return AggregateResult{RateLimit: liveRateLimit}, ctx.Err()
		}
	}
}
