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

func writeKeepAlive(w http.ResponseWriter) error {
	if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil {
		return err
	}
	return flushWriter(w)
}

func writeSSEJSON(w http.ResponseWriter, payload []byte) error {
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	if _, err := w.Write([]byte("\n\n")); err != nil {
		return err
	}
	return flushWriter(w)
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
	case "response.completed", "response.incomplete", "response.failed":
		return true
	default:
		return false
	}
}

// StreamResponsesPassThrough forwards canonical Responses SSE events with an
// immediate flush per event and emits SSE comment keep-alives while waiting.
// Once headers are committed the caller must not fail over; this function only
// reports errors so the caller can record stats.
func StreamResponsesPassThrough(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive time.Duration) error {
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
	terminal := false
	for !terminal {
		select {
		case result, ok := <-events:
			if !ok {
				return errors.New("gateway: upstream SSE pump closed")
			}
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return errors.New("gateway: upstream stream ended before a terminal response event")
				}
				return result.err
			}
			if _, err := w.Write(result.event.Format()); err != nil {
				return err
			}
			if err := flushWriter(w); err != nil {
				return err
			}
			terminal = terminalResponseEvent(result.event)
		case <-ticks:
			if err := writeKeepAlive(w); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// StreamChatCompletion converts a Responses SSE stream into Chat Completions
// SSE chunks and always terminates successful streams with data: [DONE].
func StreamChatCompletion(ctx context.Context, w http.ResponseWriter, body io.ReadCloser, keepAlive time.Duration) error {
	defer body.Close()
	events, stop := pumpSSE(body)
	defer stop()
	translator := NewChatStreamTranslator()
	var ticker *time.Ticker
	var ticks <-chan time.Time
	if keepAlive > 0 {
		ticker = time.NewTicker(keepAlive)
		ticks = ticker.C
		defer ticker.Stop()
	}
	terminal := false
	for !terminal {
		select {
		case result, ok := <-events:
			if !ok {
				return errors.New("gateway: upstream SSE pump closed")
			}
			if result.err != nil {
				if errors.Is(result.err, io.EOF) {
					return errors.New("gateway: upstream stream ended before a terminal response event")
				}
				return result.err
			}
			chunks, err := translator.Handle(result.event)
			if err != nil {
				return err
			}
			for _, chunk := range chunks {
				if err := writeSSEJSON(w, chunk); err != nil {
					return err
				}
			}
			if terminalResponseEvent(result.event) {
				terminal = true
				if _, err := io.WriteString(w, "data: [DONE]\n\n"); err != nil {
					return err
				}
				return flushWriter(w)
			}
		case <-ticks:
			if err := writeKeepAlive(w); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// AggregateResult is the terminal object of a forced-streaming Responses call.
type AggregateResult struct {
	Response     map[string]any
	TerminalType string
}

// AggregateResponsesStream reads until response.completed/incomplete/failed
// and returns the embedded standard Responses API object.
func AggregateResponsesStream(ctx context.Context, body io.ReadCloser) (AggregateResult, error) {
	defer body.Close()
	scanner := upstream.NewSSEScanner(body)
	for {
		if err := ctx.Err(); err != nil {
			return AggregateResult{}, err
		}
		event, err := scanner.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return AggregateResult{}, fmt.Errorf("gateway: stream ended before a terminal response event")
			}
			return AggregateResult{}, err
		}
		if !terminalResponseEvent(event) {
			continue
		}
		var data map[string]any
		if err := json.Unmarshal([]byte(event.Data), &data); err != nil {
			return AggregateResult{}, fmt.Errorf("gateway: terminal SSE event is invalid JSON: %w", err)
		}
		response, _ := data["response"].(map[string]any)
		if response == nil {
			return AggregateResult{}, fmt.Errorf("gateway: terminal SSE event has no response object")
		}
		return AggregateResult{Response: response, TerminalType: eventType(event)}, nil
	}
}
