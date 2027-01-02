package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"sync"
	"time"

	"pi-codex/internal/pool"
	"pi-codex/internal/upstream"
	"pi-codex/internal/usage"
)

// requestTrace collects one downstream request's journal entry while it moves
// through account selection, failover, and streaming.
type requestTrace struct {
	mu         sync.Mutex
	entry      usage.Entry
	started    time.Time
	firstToken time.Time
}

type traceKey struct{}

func traceFrom(ctx context.Context) *requestTrace {
	trace, _ := ctx.Value(traceKey{}).(*requestTrace)
	return trace
}

func (t *requestTrace) attempt(account pool.AccountSnapshot) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entry.Attempts++
	t.entry.AccountID = account.ID
	t.entry.AccountLabel = accountLabel(account)
}

func (t *requestTrace) failover(account pool.AccountSnapshot, failure *upstream.Error) {
	if t == nil || failure == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entry.Failovers = append(t.entry.Failovers, usage.Failover{
		AccountID:    account.ID,
		AccountLabel: accountLabel(account),
		Kind:         string(failure.Kind),
		Status:       failure.StatusCode,
		Reason:       failure.Reason,
	})
}

func (t *requestTrace) markFirstToken() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.firstToken.IsZero() {
		t.firstToken = time.Now()
	}
	t.mu.Unlock()
}

func hasTextDelta(event upstream.SSEEvent) bool {
	if eventType(event) != "response.output_text.delta" {
		return false
	}
	var data struct {
		Delta string `json:"delta"`
	}
	return json.Unmarshal([]byte(event.Data), &data) == nil && data.Delta != ""
}

func (t *requestTrace) setResult(status string, failure error, response map[string]any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entry.Status = status
	if failure != nil {
		t.entry.Error = journalErrorMessage(failure)
	}
	if response == nil {
		return
	}
	if model, _ := response["model"].(string); model != "" {
		t.entry.UpstreamModel = model
	}
	if tier, _ := response["service_tier"].(string); tier != "" {
		t.entry.ServiceTier = tier
	}
	if reasoning, _ := response["reasoning"].(map[string]any); reasoning != nil {
		if effort, _ := reasoning["effort"].(string); effort != "" {
			t.entry.EchoEffort = effort
		}
	}
	if u, _ := response["usage"].(map[string]any); u != nil {
		t.entry.InputTokens = int64FromAny(u["input_tokens"])
		t.entry.OutputTokens = int64FromAny(u["output_tokens"])
		t.entry.TotalTokens = int64FromAny(u["total_tokens"])
		if details, _ := u["input_tokens_details"].(map[string]any); details != nil {
			t.entry.CachedTokens = int64FromAny(details["cached_tokens"])
		}
		if details, _ := u["output_tokens_details"].(map[string]any); details != nil {
			t.entry.ReasoningTokens = int64FromAny(details["reasoning_tokens"])
		}
		if t.entry.TotalTokens == 0 {
			t.entry.TotalTokens = t.entry.InputTokens + t.entry.OutputTokens
		}
	}
}

// setOutcomeFromError classifies a failure that ended the request.
func (t *requestTrace) setOutcomeFromError(err error) {
	var upstreamErr *upstream.Error
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		t.setResult("canceled", err, nil)
	case errors.Is(err, pool.ErrNoAvailableAccounts):
		t.setResult("no_account", err, nil)
	case errors.As(err, &upstreamErr):
		t.setResult(string(upstreamErr.Kind), err, nil)
	default:
		t.setResult("error", err, nil)
	}
}

// setStreamOutcome records the terminal state of a committed stream.
func (t *requestTrace) setStreamOutcome(outcome StreamOutcome, err error) {
	switch {
	case outcome.Failure != nil:
		t.setResult(string(outcome.Failure.Kind), outcome.Failure, outcome.Response)
	case err != nil:
		t.setOutcomeFromError(err)
	default:
		t.setResult(terminalStatus(outcome.TerminalType), nil, outcome.Response)
	}
}

func terminalStatus(terminalType string) string {
	if terminalType == "response.incomplete" {
		return "incomplete"
	}
	return "ok"
}

var opaqueSecretPattern = regexp.MustCompile(`[A-Za-z0-9_\-.]{32,}`)

// journalErrorMessage keeps the human-readable upstream message (for example
// why a request was rejected) while redacting anything token-like.
func journalErrorMessage(err error) string {
	message := err.Error()
	var upstreamErr *upstream.Error
	if errors.As(err, &upstreamErr) && upstreamErr.Transport == nil {
		message = upstreamErr.Diagnostic()
		if upstreamErr.Kind == upstream.KindAccount {
			return message
		}
		var body struct {
			Error struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			} `json:"error"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(upstreamErr.Body, &body) == nil {
			detail := body.Error.Message
			if detail == "" {
				detail = body.Detail
			}
			if body.Error.Code != "" {
				detail = body.Error.Code + ": " + detail
			}
			if detail != "" {
				message += " — " + detail
			}
		}
	}
	message = opaqueSecretPattern.ReplaceAllString(message, "[redacted]")
	if len(message) > 400 {
		message = message[:400]
	}
	return message
}

func accountLabel(account pool.AccountSnapshot) string {
	if account.Label != "" {
		return account.Label
	}
	return account.Email
}

func newRequestID() string {
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	return "req_" + hex.EncodeToString(raw[:])
}

// beginTrace sanitizes the upstream payload once, describes what will be sent
// upstream, and attaches the trace to the request context. Account-scoped
// prompt_cache_key derivation happens per attempt so failovers never link two
// accounts with the same cache key.
func (s *Service) beginTrace(ctx context.Context, endpoint string, stream bool, input ProxyInput, downstream map[string]any, payload []byte) (context.Context, *requestTrace, []byte, string) {
	trace := &requestTrace{started: time.Now()}
	trace.entry = usage.Entry{
		ID:              newRequestID(),
		At:              trace.started.UnixMilli(),
		Endpoint:        endpoint,
		Stream:          stream,
		RequestedEffort: requestedEffort(downstream),
		ClientUA:        truncate(input.UserAgent, 120),
		KeyID:           input.KeyID,
		KeyName:         input.KeyName,
		KeyStrategy:     input.Selection.Strategy,
	}
	if input.SessionID != "" {
		sum := sha256.Sum256([]byte(input.KeyID + "\x00" + input.SessionID))
		trace.entry.Session = hex.EncodeToString(sum[:4])
	}
	sanitized, report, err := upstream.SanitizeResponsesPayloadReport(payload)
	if err != nil {
		sanitized = payload
	}
	trace.entry.StrippedFields = report.StrippedFields
	trace.entry.DroppedTools = report.DroppedTools
	describePayload(&trace.entry, sanitized)
	baseCacheKey := basePromptCacheKey(sanitized, input.KeyID, input.SessionID)
	trace.entry.PromptCacheKey = baseCacheKey != ""
	if trace.entry.SentEffort == "" {
		trace.entry.DefaultEffort = s.cachedDefaultEffort(trace.entry.Model)
	}
	return context.WithValue(ctx, traceKey{}, trace), trace, sanitized, baseCacheKey
}

func basePromptCacheKey(payload []byte, keyID, sessionID string) string {
	var parsed struct {
		PromptCacheKey string `json:"prompt_cache_key"`
	}
	if json.Unmarshal(payload, &parsed) == nil && parsed.PromptCacheKey != "" {
		return "explicit\x00" + keyID + "\x00" + parsed.PromptCacheKey
	}
	if sessionID != "" {
		return "session\x00" + keyID + "\x00" + sessionID
	}
	return ""
}

func (s *Service) finishTrace(trace *requestTrace, httpStatus int) {
	if trace == nil || s.Journal == nil {
		return
	}
	trace.mu.Lock()
	entry := trace.entry
	entry.HTTPStatus = httpStatus
	entry.DurationMs = time.Since(trace.started).Milliseconds()
	if !trace.firstToken.IsZero() {
		entry.FirstTokenMs = new(trace.firstToken.Sub(trace.started).Milliseconds())
	}
	if entry.Status == "" {
		entry.Status = "error"
	}
	trace.mu.Unlock()
	s.Journal.Record(entry)
}

func requestedEffort(downstream map[string]any) string {
	if effort, _ := downstream["reasoning_effort"].(string); effort != "" {
		return effort
	}
	if reasoning, _ := downstream["reasoning"].(map[string]any); reasoning != nil {
		effort, _ := reasoning["effort"].(string)
		return effort
	}
	return ""
}

func (s *Service) cachedDefaultEffort(model string) string {
	if model == "" {
		return ""
	}
	s.modelsMu.Lock()
	cache := s.modelsCache
	s.modelsMu.Unlock()
	if len(cache) == 0 {
		return ""
	}
	entry, ok := FindModel(cache, model)
	if !ok {
		return ""
	}
	effort, _ := entry["default_reasoning_level"].(string)
	return effort
}

func describePayload(entry *usage.Entry, payload []byte) {
	entry.RequestBytes = len(payload)
	var p struct {
		Model     string `json:"model"`
		Reasoning *struct {
			Effort  string `json:"effort"`
			Summary string `json:"summary"`
		} `json:"reasoning"`
		Text *struct {
			Verbosity string `json:"verbosity"`
		} `json:"text"`
		ServiceTier string `json:"service_tier"`
		Tools       []struct {
			Type  string            `json:"type"`
			Tools []json.RawMessage `json:"tools"`
		} `json:"tools"`
		Input []struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
			Output  json.RawMessage `json:"output"`
		} `json:"input"`
		PromptCacheKey string `json:"prompt_cache_key"`
	}
	_ = json.Unmarshal(payload, &p)
	entry.Model = p.Model
	if p.Reasoning != nil {
		entry.SentEffort = p.Reasoning.Effort
		entry.SentSummary = p.Reasoning.Summary
	}
	if p.Text != nil {
		entry.Verbosity = p.Text.Verbosity
	}
	entry.ServiceTier = p.ServiceTier
	entry.PromptCacheKey = p.PromptCacheKey != ""
	counts := map[string]int{}
	for _, tool := range p.Tools {
		counts[tool.Type]++
		if tool.Type == "namespace" {
			entry.ToolCount += len(tool.Tools)
		} else {
			entry.ToolCount++
		}
	}
	for toolType, count := range counts {
		entry.ToolTypes = append(entry.ToolTypes, fmt.Sprintf("%s×%d", toolType, count))
	}
	sort.Strings(entry.ToolTypes)
	entry.InputItems = len(p.Input)
	for _, item := range p.Input {
		entry.Images += countImageParts(item.Content) + countImageParts(item.Output)
	}
}

func countImageParts(raw json.RawMessage) int {
	var parts []struct {
		Type string `json:"type"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &parts) != nil {
		return 0
	}
	n := 0
	for _, part := range parts {
		if part.Type == "input_image" {
			n++
		}
	}
	return n
}

func truncate(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

// statusWriter remembers the status code written downstream while keeping
// streaming (Flush) and ResponseController (Unwrap) support.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
