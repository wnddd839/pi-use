package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/upstream"
	"pi-codex/internal/usage"
)

// Service coordinates pool selection, refresh serialization, failover, model
// caching, streaming, and downstream response conversion.
type Service struct {
	Pool                *pool.Pool
	Upstream            *upstream.Client
	Refresh             pool.RefreshFunc
	RetryBudget         int
	KeepAliveInterval   time.Duration
	ModelsCacheTTL      time.Duration
	UpstreamIdleTimeout time.Duration
	Journal             *usage.Journal

	modelsMu       sync.Mutex
	modelsCachedAt time.Time
	modelsCache    []byte
	modelsInFlight *modelsFlight
	now            func() time.Time
}

type modelsFlight struct {
	done chan struct{}
	data []byte
	err  error
}

// NewService constructs the gateway service.
func NewService(accountPool *pool.Pool, upstreamClient *upstream.Client, refresh pool.RefreshFunc, retryBudget int, modelsTTL time.Duration) *Service {
	if retryBudget <= 0 {
		retryBudget = 3
	}
	if modelsTTL <= 0 {
		modelsTTL = time.Minute
	}
	return &Service{
		Pool:                accountPool,
		Upstream:            upstreamClient,
		Refresh:             refresh,
		RetryBudget:         retryBudget,
		KeepAliveInterval:   15 * time.Second,
		ModelsCacheTTL:      modelsTTL,
		UpstreamIdleTimeout: 5 * time.Minute,
		now:                 time.Now,
	}
}

type openResult struct {
	response  *http.Response
	account   pool.AccountSnapshot
	clientErr *upstream.Error
	err       error
}

func classifyUnexpected(err error) *upstream.Error {
	var upstreamErr *upstream.Error
	if errors.As(err, &upstreamErr) {
		return upstreamErr
	}
	return upstream.TransportError(err)
}

func (s *Service) cooldownAndRecord(accountID string, upstreamErr *upstream.Error, latency time.Duration) {
	category := string(upstreamErr.Kind)
	diagnostic := upstreamErr.Diagnostic()
	until := upstreamErr.CooldownUntil(s.now())
	if upstreamErr.Kind == upstream.KindAuth && upstreamErr.Transport != nil && oauth.IsTerminalRefreshError(upstreamErr.Transport) {
		// The refresh token is dead; retrying it every 5 minutes is pointless.
		diagnostic = "refresh token invalid; sign in again"
		until = s.now().Add(24 * time.Hour)
	}
	s.Pool.RecordFailure(accountID, category, upstreamErr.StatusCode, latency, diagnostic)
	_ = s.Pool.SetCooldown(accountID, "upstream", until, diagnostic)
	log.Printf("pi-codex: account %s %s failure (%s), cooling until %s", accountID, category, diagnostic, until.Format(time.RFC3339))
}

func logClientError(accountID string, upstreamErr *upstream.Error) {
	message := strings.TrimSpace(string(upstreamErr.Body))
	if len(message) > 400 {
		message = message[:400]
	}
	log.Printf("pi-codex: account %s upstream rejected request with HTTP %d: %s", accountID, upstreamErr.StatusCode, message)
}

func validAffinityIDs(sessionID, clientRequestID string) bool {
	return upstream.ValidateAffinityID(sessionID) && upstream.ValidateAffinityID(clientRequestID)
}

func callerCancellation(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled)
}

// openResponsesStream selects accounts and retries only while absolutely no
// downstream bytes have been written. Client errors are returned separately so
// callers can forward them verbatim without failover.
func (s *Service) openResponsesStream(ctx context.Context, payload []byte, sessionID, clientRequestID string) openResult {
	budget := s.RetryBudget
	return s.openResponsesStreamWithBudget(ctx, payload, sessionID, clientRequestID, &budget)
}

// openResponsesStreamWithBudget is openResponsesStream with a caller-owned
// attempt budget. Non-streaming aggregation can therefore count a truncated
// upstream stream against the same transport retry budget instead of restarting
// the budget for every failover stage.
func (s *Service) openResponsesStreamWithBudget(ctx context.Context, payload []byte, sessionID, clientRequestID string, budget *int) openResult {
	if !validAffinityIDs(sessionID, clientRequestID) {
		return openResult{err: errors.New("gateway: invalid session or client request id")}
	}
	var lastErr error
	for *budget > 0 {
		*budget = *budget - 1
		routing := routingFrom(ctx)
		account, err := s.Pool.AcquireWith(routing.pin(sessionID), routing.selection)
		if err != nil {
			if lastErr != nil {
				return openResult{err: lastErr}
			}
			return openResult{err: err}
		}
		trace := traceFrom(ctx)
		trace.attempt(account)
		started := s.now()
		accessToken, err := s.Pool.EnsureFreshToken(ctx, account.ID, 3*time.Minute, s.Refresh)
		if err != nil {
			if callerCancellation(ctx, err) {
				return openResult{err: err}
			}
			latency := time.Since(started)
			authErr := &upstream.Error{Kind: upstream.KindAuth, StatusCode: 401, Transport: err, Header: make(http.Header)}
			s.cooldownAndRecord(account.ID, authErr, latency)
			trace.failover(account, authErr)
			s.Pool.UnpinSession(routing.pin(sessionID), account.ID)
			lastErr = err
			continue
		}
		call := func(token string) (*http.Response, error) {
			return s.Upstream.Responses(ctx, upstream.Request{
				AccessToken:     token,
				Proxy:           account.Proxy,
				SessionID:       sessionID,
				ClientRequestID: clientRequestID,
				Payload:         payload,
			})
		}
		response, err := call(accessToken)
		if err == nil {
			return openResult{response: response, account: account}
		}
		if callerCancellation(ctx, err) {
			return openResult{err: err}
		}
		upstreamErr := classifyUnexpected(err)
		if upstreamErr.Kind == upstream.KindAuth {
			// A proactive token can still be revoked. Force exactly one refresh
			// for the token that failed, then retry the same account once.
			refreshed, refreshErr := s.Pool.ForceRefreshToken(ctx, account.ID, accessToken, s.Refresh)
			if refreshErr == nil && refreshed != "" {
				response, err = call(refreshed)
				if err == nil {
					return openResult{response: response, account: account}
				}
				upstreamErr = classifyUnexpected(err)
			} else if refreshErr != nil {
				upstreamErr = &upstream.Error{Kind: upstream.KindAuth, StatusCode: 401, Transport: refreshErr, Header: make(http.Header)}
			}
		}
		if callerCancellation(ctx, err) {
			return openResult{err: err}
		}
		latency := time.Since(started)
		if upstreamErr.Kind == upstream.KindClient {
			s.Pool.RecordFailure(account.ID, "client", upstreamErr.StatusCode, latency, upstreamErr.Diagnostic())
			logClientError(account.ID, upstreamErr)
			return openResult{clientErr: upstreamErr, account: account}
		}
		s.cooldownAndRecord(account.ID, upstreamErr, latency)
		if upstreamErr.Kind == upstream.KindQuota || upstreamErr.Kind == upstream.KindAuth || upstreamErr.Kind == upstream.KindAccount {
			s.Pool.UnpinSession(routing.pin(sessionID), account.ID)
		}
		trace.failover(account, upstreamErr)
		lastErr = upstreamErr
	}
	if lastErr == nil {
		lastErr = errors.New("gateway: upstream retry budget exhausted")
	}
	return openResult{err: lastErr}
}

type aggregateOutcome struct {
	result     AggregateResult
	clientErr  *upstream.Error
	failureErr *upstream.Error
	err        error
	truncated  bool
}

// aggregateResponses opens the forced-upstream-streaming Responses call and
// retries a truncated or malformed stream while downstream is still completely
// uncommitted. Once a terminal response object is available, token usage and
// success are recorded exactly once for the account that produced it.
func (s *Service) aggregateResponses(ctx context.Context, payload []byte, sessionID, clientRequestID string) aggregateOutcome {
	budget := s.RetryBudget
	var lastErr error
	for budget > 0 {
		opened := s.openResponsesStreamWithBudget(ctx, payload, sessionID, clientRequestID, &budget)
		if opened.clientErr != nil {
			return aggregateOutcome{clientErr: opened.clientErr}
		}
		if opened.err != nil {
			return aggregateOutcome{err: opened.err}
		}
		aggregated, err := AggregateResponsesStreamWithIdle(ctx, opened.response.Body, s.UpstreamIdleTimeout)
		if err == nil {
			if aggregated.Failure != nil {
				failure := aggregated.Failure
				traceFrom(ctx).failover(opened.account, failure)
				if failure.Kind == upstream.KindQuota || failure.Kind == upstream.KindTransient || failure.Kind == upstream.KindAccount {
					s.cooldownAndRecord(opened.account.ID, failure, 0)
					if failure.Kind != upstream.KindTransient {
						s.Pool.UnpinSession(routingFrom(ctx).pin(sessionID), opened.account.ID)
					}
					if budget > 0 {
						lastErr = failure
						continue
					}
				} else {
					s.Pool.RecordFailure(opened.account.ID, string(failure.Kind), failure.StatusCode, 0, failure.Diagnostic())
				}
				return aggregateOutcome{failureErr: failure}
			}
			recordUsage(s.Pool, opened.account.ID, aggregated.Response)
			s.Pool.RecordSuccess(opened.account.ID, 0)
			return aggregateOutcome{result: aggregated}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return aggregateOutcome{err: ctxErr}
		}
		streamErr := upstream.TransportError(err)
		s.Pool.RecordFailure(opened.account.ID, "transient", 0, 0, streamErr.Diagnostic())
		_ = s.Pool.SetCooldown(opened.account.ID, "upstream", streamErr.CooldownUntil(s.now()), streamErr.Diagnostic())
		traceFrom(ctx).failover(opened.account, streamErr)
		lastErr = streamErr
	}
	if lastErr == nil {
		lastErr = errors.New("gateway: upstream retry budget exhausted")
	}
	var upstreamErr *upstream.Error
	truncated := !errors.As(lastErr, &upstreamErr) || upstreamErr.Transport != nil || len(upstreamErr.Body) == 0
	return aggregateOutcome{err: lastErr, truncated: truncated}
}

// ProxyInput is a downstream API request plus optional affinity metadata.
type ProxyInput struct {
	Body            []byte
	SessionID       string
	ClientRequestID string
	UserAgent       string
	// KeyID and KeyName identify the downstream API key; Selection limits
	// and orders the accounts that key may use.
	KeyID     string
	KeyName   string
	Selection pool.Selection
}

type routingKey struct{}

type requestRouting struct {
	keyID     string
	selection pool.Selection
}

func routingFrom(ctx context.Context) requestRouting {
	routing, _ := ctx.Value(routingKey{}).(requestRouting)
	return routing
}

func (r requestRouting) pin(sessionID string) string {
	if sessionID == "" || r.keyID == "" {
		return sessionID
	}
	return r.keyID + "\x00" + sessionID
}

// proxyMode is what differs between the Responses and Chat Completions
// endpoints: how a committed stream is rendered and how a final response
// object is converted for non-stream clients.
type proxyMode struct {
	endpoint string
	stream   func(ctx context.Context, w http.ResponseWriter, body io.ReadCloser) (StreamOutcome, error)
	render   func(response map[string]any) any
}

// proxy runs one downstream request through account selection, failover, and
// streaming or aggregation, and records it in the request journal.
func (s *Service) proxy(ctx context.Context, w http.ResponseWriter, input ProxyInput, downstream map[string]any, payload []byte, stream bool, mode proxyMode) {
	ctx = context.WithValue(ctx, routingKey{}, requestRouting{keyID: input.KeyID, selection: input.Selection})
	ctx, trace, payload := s.beginTrace(ctx, mode.endpoint, stream, input, downstream, payload)
	allowed := input.Selection.Accounts
	sw := &statusWriter{ResponseWriter: w}
	defer func() { s.finishTrace(trace, sw.status) }()
	if stream {
		result := s.openResponsesStream(ctx, payload, input.SessionID, input.ClientRequestID)
		if result.clientErr != nil {
			trace.setResult(string(upstream.KindClient), result.clientErr, nil)
			writeVerbatimUpstreamError(sw, result.clientErr)
			return
		}
		if result.err != nil {
			trace.setOutcomeFromError(result.err)
			s.writePoolExhaustedError(sw, result.err, allowed)
			return
		}
		writeSSEHeaders(sw)
		outcome, err := mode.stream(ctx, sw, result.response.Body)
		recordStreamOutcome(s.Pool, result.account.ID, err, outcome)
		trace.setStreamOutcome(outcome, err)
		return
	}
	aggregated := s.aggregateResponses(ctx, payload, input.SessionID, input.ClientRequestID)
	switch {
	case aggregated.clientErr != nil:
		trace.setResult(string(upstream.KindClient), aggregated.clientErr, nil)
		writeVerbatimUpstreamError(sw, aggregated.clientErr)
	case aggregated.failureErr != nil:
		trace.setResult(string(aggregated.failureErr.Kind), aggregated.failureErr, nil)
		writeVerbatimUpstreamError(sw, aggregated.failureErr)
	case aggregated.err != nil:
		trace.setOutcomeFromError(aggregated.err)
		if aggregated.truncated {
			writeOpenAIError(sw, http.StatusBadGateway, "server_error", "upstream stream ended before a terminal response event")
			return
		}
		s.writePoolExhaustedError(sw, aggregated.err, allowed)
	default:
		trace.setResult(terminalStatus(aggregated.result.TerminalType), nil, aggregated.result.Response)
		writeJSON(sw, http.StatusOK, mode.render(aggregated.result.Response))
	}
}

// ProxyResponses proxies POST /responses. Non-stream downstream requests are
// internally forced through the upstream SSE protocol and aggregated.
func (s *Service) ProxyResponses(ctx context.Context, w http.ResponseWriter, input ProxyInput) {
	if !validAffinityIDs(input.SessionID, input.ClientRequestID) {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "session and client request identifiers must be printable ASCII of at most 128 bytes")
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(input.Body, &payload); err != nil || payload == nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "request body must be a JSON object")
		return
	}
	stream, _ := payload["stream"].(bool)
	s.proxy(ctx, w, input, payload, input.Body, stream, proxyMode{
		endpoint: "responses",
		stream: func(ctx context.Context, w http.ResponseWriter, body io.ReadCloser) (StreamOutcome, error) {
			return StreamResponsesPassThroughOutcome(ctx, w, body, s.KeepAliveInterval, s.UpstreamIdleTimeout)
		},
		render: func(response map[string]any) any { return response },
	})
}

// writePoolExhaustedError renders the failure of every retry-budget attempt.
// A real upstream error response (for example the usage-limit 429) is forwarded
// verbatim with its status and a Retry-After header. When no account was ever
// selectable, the client instead learns when the earliest cooldown ends.
func (s *Service) writePoolExhaustedError(w http.ResponseWriter, err error, allowed []string) {
	var upstreamErr *upstream.Error
	if errors.As(err, &upstreamErr) && len(upstreamErr.Body) > 0 {
		delay := upstreamErr.RetryAfter
		if delay <= 0 {
			delay = time.Until(upstreamErr.CooldownUntil(s.now()))
		}
		writeRetryAfterHeader(w, delay)
		writeVerbatimUpstreamError(w, upstreamErr)
		return
	}
	if until, ok := s.Pool.EarliestEnabledCooldownEnd(allowed...); ok {
		writeRetryAfterHeader(w, time.Until(until))
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{
		"message": "no upstream account is currently available",
		"type":    "server_error",
		"code":    "no_available_account",
	}})
}

func writeRetryAfterHeader(w http.ResponseWriter, delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	seconds := int(delay.Round(time.Second).Seconds())
	if seconds < 1 && delay > 0 {
		seconds = 1
	}
	if seconds > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", seconds))
	}
}

// ProxyChatCompletions proxies POST /chat/completions through the official
// Responses API, including full streaming and non-streaming compatibility.
func (s *Service) ProxyChatCompletions(ctx context.Context, w http.ResponseWriter, input ProxyInput) {
	if !validAffinityIDs(input.SessionID, input.ClientRequestID) {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "session and client request identifiers must be printable ASCII of at most 128 bytes")
		return
	}
	var original map[string]any
	if err := json.Unmarshal(input.Body, &original); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "request body must be a JSON object")
		return
	}
	translated, err := TranslateChatCompletionsRequest(input.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	stream, _ := original["stream"].(bool)
	includeUsage := true
	if options, ok := original["stream_options"].(map[string]any); ok {
		if value, present := options["include_usage"].(bool); present && !value {
			includeUsage = false
		}
	}
	s.proxy(ctx, w, input, original, translated, stream, proxyMode{
		endpoint: "chat.completions",
		stream: func(ctx context.Context, w http.ResponseWriter, body io.ReadCloser) (StreamOutcome, error) {
			return StreamChatCompletionOutcome(ctx, w, body, s.KeepAliveInterval, s.UpstreamIdleTimeout, includeUsage)
		},
		render: func(response map[string]any) any { return ResponseObjectToChatCompletion(response) },
	})
}

func writeSSEHeaders(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "text/event-stream")
	header.Set("Cache-Control", "no-cache")
	header.Set("Connection", "keep-alive")
	header.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "JSON encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeOpenAIError(w http.ResponseWriter, status int, errorType, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{
		"message": message,
		"type":    errorType,
	}})
}

func writeVerbatimUpstreamError(w http.ResponseWriter, upstreamErr *upstream.Error) {
	status := upstreamErr.StatusCode
	if status == 0 {
		status = http.StatusBadGateway
	}
	if upstream.IsHTMLResponse(upstreamErr.Header, upstreamErr.Body) {
		// Never forward edge HTML pages (Cloudflare challenges, proxy error
		// pages) to OpenAI-compatible clients; they expect JSON.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		encoded, _ := json.Marshal(map[string]any{"error": map[string]any{
			"message": fmt.Sprintf("upstream returned an HTML error page (HTTP %d); the account egress may be blocked by Cloudflare", status),
			"type":    "upstream_error",
		}})
		_, _ = w.Write(encoded)
		return
	}
	contentType := upstreamErr.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	if len(upstreamErr.Body) > 0 {
		_, _ = w.Write(upstreamErr.Body)
		return
	}
	encoded, _ := json.Marshal(map[string]any{"error": map[string]any{"message": upstreamErr.Error(), "type": "upstream_error"}})
	_, _ = w.Write(encoded)
}

func recordStreamOutcome(accountPool *pool.Pool, accountID string, err error, outcome StreamOutcome) {
	if outcome.Failure != nil {
		accountPool.RecordFailure(accountID, string(outcome.Failure.Kind), outcome.Failure.StatusCode, 0, outcome.Failure.Diagnostic())
		_ = accountPool.SetCooldown(accountID, "upstream", outcome.Failure.CooldownUntil(time.Now()), outcome.Failure.Diagnostic())
		return
	}
	if err == nil {
		if outcome.Response != nil {
			recordUsage(accountPool, accountID, outcome.Response)
		}
		accountPool.RecordSuccess(accountID, 0)
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	accountPool.RecordFailure(accountID, "transient", 0, 0, upstream.TransportError(err).Diagnostic())
}

func recordUsage(accountPool *pool.Pool, accountID string, response map[string]any) {
	usage, _ := response["usage"].(map[string]any)
	if usage == nil {
		return
	}
	accountPool.AddTokenUsage(accountID, int64FromAny(usage["input_tokens"]), int64FromAny(usage["output_tokens"]))
}

// TestAccount performs a live uncached GET /models connectivity probe for one account.
func (s *Service) TestAccount(ctx context.Context, accountID string) error {
	account, ok := s.Pool.Get(accountID)
	if !ok {
		return fmt.Errorf("account not found")
	}
	started := time.Now()
	token, err := s.Pool.EnsureFreshToken(ctx, account.ID, 3*time.Minute, s.Refresh)
	if err == nil {
		_, err = s.Upstream.Models(ctx, upstream.Request{AccessToken: token, Proxy: account.Proxy})
	}
	if err != nil {
		if callerCancellation(ctx, err) {
			return err
		}
		upstreamErr := classifyUnexpected(err)
		s.Pool.RecordFailure(account.ID, string(upstreamErr.Kind), upstreamErr.StatusCode, time.Since(started), upstreamErr.Diagnostic())
		return err
	}
	s.Pool.RecordSuccess(account.ID, time.Since(started))
	return nil
}

// Models returns the upstream model list with a 60-second-style cache and
// singleflight collapse. If every account fails, a curated static OpenAI list
// keeps compatible clients functional. fresh bypasses the cache (but still
// shares an in-flight fetch).
func (s *Service) Models(ctx context.Context, fresh ...bool) ([]byte, error) {
	bypassCache := len(fresh) > 0 && fresh[0]
	s.modelsMu.Lock()
	if !bypassCache && len(s.modelsCache) > 0 && s.now().Before(s.modelsCachedAt.Add(s.ModelsCacheTTL)) {
		data := append([]byte(nil), s.modelsCache...)
		s.modelsMu.Unlock()
		return data, nil
	}
	if flight := s.modelsInFlight; flight != nil {
		s.modelsMu.Unlock()
		select {
		case <-flight.done:
			return append([]byte(nil), flight.data...), flight.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	flight := &modelsFlight{done: make(chan struct{})}
	s.modelsInFlight = flight
	s.modelsMu.Unlock()

	data, err := s.loadModels(ctx, pool.Selection{})
	s.modelsMu.Lock()
	if err == nil {
		s.modelsCache = append([]byte(nil), data...)
		s.modelsCachedAt = s.now()
	}
	flight.data = data
	flight.err = err
	s.modelsInFlight = nil
	close(flight.done)
	s.modelsMu.Unlock()
	return data, err
}

// ScopedModels avoids the shared model cache and probes only allowed accounts.
func (s *Service) ScopedModels(ctx context.Context, selection pool.Selection) ([]byte, error) {
	return s.loadModels(ctx, pool.Selection{Accounts: selection.Accounts})
}

func (s *Service) loadModels(ctx context.Context, selection pool.Selection) ([]byte, error) {
	for attempt := 0; attempt < s.RetryBudget; attempt++ {
		account, err := s.Pool.AcquireWith("", selection)
		if err != nil {
			break
		}
		started := s.now()
		token, err := s.Pool.EnsureFreshToken(ctx, account.ID, 3*time.Minute, s.Refresh)
		if err == nil {
			var body []byte
			body, err = s.Upstream.Models(ctx, upstream.Request{AccessToken: token, Proxy: account.Proxy})
			if err == nil {
				s.Pool.RecordSuccess(account.ID, time.Since(started))
				return ConvertModelsList(body), nil
			}
		}
		if callerCancellation(ctx, err) {
			return nil, err
		}
		// Models probing must never park an account: the failure is recorded
		// for diagnostics and rotation moves on because Acquire marked the
		// account most-recently-used.
		upstreamErr := classifyUnexpected(err)
		s.Pool.RecordFailure(account.ID, string(upstreamErr.Kind), upstreamErr.StatusCode, time.Since(started), upstreamErr.Diagnostic())
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return FallbackModels(), nil
}

// ConvertModelsList converts the SIWC model inventory shape
// {"models":[{"slug":..,"display_name":..,"visibility":..}]} into the OpenAI
// list shape. Entries with an explicit visibility other than "list" are
// hidden; server order is preserved. Bodies already carrying a "data" array
// pass through unchanged.
func ConvertModelsList(body []byte) []byte {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return body
	}
	if _, hasData := root["data"]; hasData {
		return body
	}
	rawModels, hasModels := root["models"]
	if !hasModels {
		return body
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(rawModels, &entries); err != nil {
		return body
	}
	data := make([]any, 0, len(entries))
	for _, entry := range entries {
		var visibility string
		if raw, present := entry["visibility"]; present {
			_ = json.Unmarshal(raw, &visibility)
			if visibility != "list" {
				continue
			}
		}
		var slug string
		if raw, present := entry["slug"]; present {
			_ = json.Unmarshal(raw, &slug)
		}
		if slug == "" {
			continue
		}
		model := map[string]any{"id": slug, "object": "model", "created": 0, "owned_by": "openai"}
		var displayName, description, defaultLevel string
		decodeModelField(entry, "display_name", &displayName)
		decodeModelField(entry, "description", &description)
		decodeModelField(entry, "default_reasoning_level", &defaultLevel)
		if displayName != "" {
			model["display_name"] = displayName
		}
		if description != "" {
			model["description"] = description
		}
		addModelMetadata(model, entry, defaultLevel)
		data = append(data, model)
	}
	encoded, err := json.Marshal(map[string]any{"object": "list", "data": data})
	if err != nil {
		return body
	}
	return encoded
}

func decodeModelField(entry map[string]json.RawMessage, key string, dst any) {
	if raw, present := entry[key]; present {
		_ = json.Unmarshal(raw, dst)
	}
}

// addModelMetadata exposes the SIWC context window, reasoning levels, and input
// modalities in the field names common OpenAI-compatible clients read
// (OpenAI/LiteLLM style, OpenCode/models.dev style, and Codex style).
func addModelMetadata(model map[string]any, entry map[string]json.RawMessage, defaultLevel string) {
	var contextWindow, maxContextWindow int64
	decodeModelField(entry, "context_window", &contextWindow)
	decodeModelField(entry, "max_context_window", &maxContextWindow)
	if contextWindow > 0 {
		model["context_window"] = contextWindow
		model["context_length"] = contextWindow
		model["max_input_tokens"] = contextWindow
		model["limit"] = map[string]any{"context": contextWindow}
	}
	if maxContextWindow > 0 {
		model["max_context_window"] = maxContextWindow
	}
	var levels []struct {
		Effort      string `json:"effort"`
		Description string `json:"description"`
	}
	decodeModelField(entry, "supported_reasoning_levels", &levels)
	efforts := make([]string, 0, len(levels))
	supported := make([]any, 0, len(levels))
	variants := make(map[string]any, len(levels))
	for _, level := range levels {
		if level.Effort == "" {
			continue
		}
		efforts = append(efforts, level.Effort)
		supported = append(supported, map[string]any{"effort": level.Effort, "description": level.Description})
		variants[level.Effort] = map[string]any{"reasoningEffort": level.Effort}
	}
	if len(efforts) > 0 {
		model["reasoning"] = true
		model["supports_reasoning"] = true
		model["reasoning_efforts"] = efforts
		model["supported_reasoning_levels"] = supported
		model["reasoning_options"] = []any{map[string]any{"type": "effort", "values": efforts}}
		model["variants"] = variants
		if defaultLevel != "" {
			model["default_reasoning_level"] = defaultLevel
			model["default_reasoning_effort"] = defaultLevel
		}
	}
	var modalities []string
	decodeModelField(entry, "input_modalities", &modalities)
	if len(modalities) > 0 {
		model["input_modalities"] = modalities
		model["modalities"] = map[string]any{"input": modalities, "output": []string{"text"}}
		for _, modality := range modalities {
			if modality == "image" {
				model["supports_vision"] = true
			}
		}
	}
	var parallel *bool
	decodeModelField(entry, "supports_parallel_tool_calls", &parallel)
	if parallel != nil {
		model["supports_parallel_tool_calls"] = *parallel
	}
	model["supports_tools"] = true
}

// FindModel returns one entry of an OpenAI-shaped model list by id.
func FindModel(list []byte, id string) (map[string]any, bool) {
	var decoded struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(list, &decoded); err != nil {
		return nil, false
	}
	for _, model := range decoded.Data {
		if modelID, _ := model["id"].(string); modelID == id {
			return model, true
		}
	}
	return nil, false
}

// FallbackModels is intentionally small and static; it is a compatibility
// fallback, not a claim about real-time upstream inventory.
func FallbackModels() []byte {
	now := int64(1_700_000_000)
	ids := []string{"gpt-6.2-sol", "gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna", "gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5.3-codex"}
	data := make([]any, 0, len(ids))
	for _, id := range ids {
		data = append(data, map[string]any{"id": id, "object": "model", "created": now, "owned_by": "openai"})
	}
	encoded, _ := json.Marshal(map[string]any{"object": "list", "data": data})
	return encoded
}
