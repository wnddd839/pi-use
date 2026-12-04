package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"pi-codex/internal/pool"
	"pi-codex/internal/upstream"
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
	s.Pool.RecordFailure(accountID, category, upstreamErr.StatusCode, latency, diagnostic)
	_ = s.Pool.SetCooldown(accountID, "upstream", upstreamErr.CooldownUntil(s.now()), diagnostic)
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
		account, err := s.Pool.Acquire(sessionID)
		if err != nil {
			return openResult{err: err}
		}
		started := s.now()
		accessToken, err := s.Pool.EnsureFreshToken(ctx, account.ID, 3*time.Minute, s.Refresh)
		if err != nil {
			if callerCancellation(ctx, err) {
				return openResult{err: err}
			}
			latency := time.Since(started)
			authErr := &upstream.Error{Kind: upstream.KindAuth, StatusCode: 401, Transport: err, Header: make(http.Header)}
			s.cooldownAndRecord(account.ID, authErr, latency)
			if sessionID != "" {
				s.Pool.UnpinSession(sessionID)
			}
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
			return openResult{clientErr: upstreamErr, account: account}
		}
		if upstreamErr.Kind == upstream.KindQuota && sessionID != "" {
			s.Pool.UnpinSession(sessionID)
		}
		if upstreamErr.Kind == upstream.KindAuth && sessionID != "" {
			s.Pool.UnpinSession(sessionID)
		}
		s.cooldownAndRecord(account.ID, upstreamErr, latency)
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
				if failure.Kind == upstream.KindQuota && sessionID != "" {
					s.Pool.UnpinSession(sessionID)
				}
				if failure.Kind == upstream.KindQuota || failure.Kind == upstream.KindTransient {
					s.cooldownAndRecord(opened.account.ID, failure, 0)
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
		lastErr = streamErr
	}
	if lastErr == nil {
		lastErr = errors.New("gateway: upstream retry budget exhausted")
	}
	return aggregateOutcome{err: lastErr}
}

// ProxyInput is a downstream API request plus optional affinity metadata.
type ProxyInput struct {
	Body            []byte
	SessionID       string
	ClientRequestID string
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
	if stream {
		result := s.openResponsesStream(ctx, input.Body, input.SessionID, input.ClientRequestID)
		if result.clientErr != nil {
			writeVerbatimUpstreamError(w, result.clientErr)
			return
		}
		if result.err != nil {
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "no upstream account could complete the request")
			return
		}
		writeSSEHeaders(w)
		outcome, err := StreamResponsesPassThroughOutcome(ctx, w, result.response.Body, s.KeepAliveInterval, s.UpstreamIdleTimeout)
		recordStreamOutcome(s.Pool, result.account.ID, err, outcome)
		return
	}
	aggregated := s.aggregateResponses(ctx, input.Body, input.SessionID, input.ClientRequestID)
	if aggregated.clientErr != nil {
		writeVerbatimUpstreamError(w, aggregated.clientErr)
		return
	}
	if aggregated.failureErr != nil {
		writeVerbatimUpstreamError(w, aggregated.failureErr)
		return
	}
	if aggregated.err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "upstream stream ended before a terminal response event")
		return
	}
	writeJSON(w, http.StatusOK, aggregated.result.Response)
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
	if stream {
		result := s.openResponsesStream(ctx, translated, input.SessionID, input.ClientRequestID)
		if result.clientErr != nil {
			writeVerbatimUpstreamError(w, result.clientErr)
			return
		}
		if result.err != nil {
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "no upstream account could complete the request")
			return
		}
		writeSSEHeaders(w)
		outcome, err := StreamChatCompletionOutcome(ctx, w, result.response.Body, s.KeepAliveInterval, s.UpstreamIdleTimeout)
		recordStreamOutcome(s.Pool, result.account.ID, err, outcome)
		return
	}
	aggregated := s.aggregateResponses(ctx, translated, input.SessionID, input.ClientRequestID)
	if aggregated.clientErr != nil {
		writeVerbatimUpstreamError(w, aggregated.clientErr)
		return
	}
	if aggregated.failureErr != nil {
		writeVerbatimUpstreamError(w, aggregated.failureErr)
		return
	}
	if aggregated.err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "upstream stream ended before a terminal response event")
		return
	}
	chat := ResponseObjectToChatCompletion(aggregated.result.Response)
	writeJSON(w, http.StatusOK, chat)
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
	contentType := upstreamErr.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	status := upstreamErr.StatusCode
	if status == 0 {
		status = http.StatusBadGateway
	}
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
// keeps compatible clients functional.
func (s *Service) Models(ctx context.Context) ([]byte, error) {
	s.modelsMu.Lock()
	if len(s.modelsCache) > 0 && s.now().Before(s.modelsCachedAt.Add(s.ModelsCacheTTL)) {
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

	data, err := s.loadModels(ctx)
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

func (s *Service) loadModels(ctx context.Context) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < s.RetryBudget; attempt++ {
		account, err := s.Pool.Acquire("")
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
				return body, nil
			}
		}
		if callerCancellation(ctx, err) {
			return nil, err
		}
		upstreamErr := classifyUnexpected(err)
		if upstreamErr.Kind == upstream.KindAuth {
			if refreshed, refreshErr := s.Pool.ForceRefreshToken(ctx, account.ID, token, s.Refresh); refreshErr == nil {
				if body, retryErr := s.Upstream.Models(ctx, upstream.Request{AccessToken: refreshed, Proxy: account.Proxy}); retryErr == nil {
					s.Pool.RecordSuccess(account.ID, time.Since(started))
					return body, nil
				} else {
					if callerCancellation(ctx, retryErr) {
						return nil, retryErr
					}
					upstreamErr = classifyUnexpected(retryErr)
				}
			} else if callerCancellation(ctx, refreshErr) {
				return nil, refreshErr
			}
		}
		if upstreamErr.Kind != upstream.KindClient {
			s.cooldownAndRecord(account.ID, upstreamErr, time.Since(started))
		} else {
			s.Pool.RecordFailure(account.ID, "client", upstreamErr.StatusCode, time.Since(started), upstreamErr.Diagnostic())
		}
		lastErr = upstreamErr
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	_ = lastErr
	return FallbackModels(), nil
}

// FallbackModels is intentionally small and static; it is a compatibility
// fallback, not a claim about real-time upstream inventory.
func FallbackModels() []byte {
	now := int64(1_700_000_000)
	ids := []string{"gpt-5", "gpt-5-mini", "gpt-5-nano", "gpt-4.1", "gpt-4.1-mini", "o4-mini"}
	data := make([]any, 0, len(ids))
	for _, id := range ids {
		data = append(data, map[string]any{"id": id, "object": "model", "created": now, "owned_by": "openai"})
	}
	encoded, _ := json.Marshal(map[string]any{"object": "list", "data": data})
	return encoded
}
