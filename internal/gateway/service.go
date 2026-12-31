package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
	"pi-codex/internal/usage"
)

const (
	defaultMaxCooldownWait = 15 * time.Second
	defaultContextWindow   = 512_000
	quotaCalibrationMinGap = 30 * time.Second
	quotaCalibrationTime   = 20 * time.Second
)

// Service coordinates pool selection, refresh serialization, failover, model
// caching, streaming, and downstream response conversion.
type Service struct {
	Pool                *pool.Pool
	Upstream            *upstream.Client
	Refresh             pool.RefreshFunc
	RefreshQuota        func(ctx context.Context, accountID string) error
	RetryBudget         int
	KeepAliveInterval   time.Duration
	ModelsCacheTTL      time.Duration
	UpstreamIdleTimeout time.Duration
	MaxCooldownWait     time.Duration
	Journal             *usage.Journal

	modelsMu       sync.Mutex
	modelsCachedAt time.Time
	modelsCache    []byte
	modelsInFlight *modelsFlight
	now            func() time.Time

	quotaSyncMu     sync.Mutex
	quotaSyncAt     map[string]time.Time
	quotaSyncClosed bool
	quotaSyncWG     sync.WaitGroup
	quotaSyncCancel context.CancelFunc
	quotaSyncCtx    context.Context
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
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &Service{
		Pool:                accountPool,
		Upstream:            upstreamClient,
		Refresh:             refresh,
		RetryBudget:         retryBudget,
		KeepAliveInterval:   15 * time.Second,
		ModelsCacheTTL:      modelsTTL,
		UpstreamIdleTimeout: 5 * time.Minute,
		MaxCooldownWait:     defaultMaxCooldownWait,
		now:                 time.Now,
		quotaSyncAt:         make(map[string]time.Time),
		quotaSyncCtx:        bgCtx,
		quotaSyncCancel:     bgCancel,
	}
}

// Close cancels and waits for any background 429 web-quota calibrations.
func (s *Service) Close() {
	s.quotaSyncMu.Lock()
	s.quotaSyncClosed = true
	cancel := s.quotaSyncCancel
	s.quotaSyncMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.quotaSyncWG.Wait()
}

func (s *Service) applyRateLimitUpdate(accountID, model string, update *upstream.RateLimitUpdate) {
	if update == nil || (update.Primary == nil && update.Secondary == nil) {
		return
	}
	s.Pool.MergeGenerationLimits(accountID, quotaWindow(update.Primary), quotaWindow(update.Secondary), s.now(), model)
}

func quotaWindow(src *upstream.RateLimitWindow) *quota.RateWindow {
	if src == nil {
		return nil
	}
	return &quota.RateWindow{
		UsedPercent:        src.UsedPercent,
		UsedPercentMissing: !src.HasUsedPercent,
		LimitWindowSeconds: src.LimitWindowSeconds,
		ResetAfterSeconds:  src.ResetAfterSeconds,
		ResetAt:            src.ResetAt,
	}
}

func (s *Service) triggerQuotaCalibration(accountID string) {
	if s.RefreshQuota == nil {
		return
	}
	account, ok := s.Pool.Get(accountID)
	if !ok || (account.WebSessionCookie == "" && account.WebSessionToken == "") {
		return
	}
	now := s.now()
	s.quotaSyncMu.Lock()
	if s.quotaSyncClosed {
		s.quotaSyncMu.Unlock()
		return
	}
	if s.quotaSyncAt == nil {
		s.quotaSyncAt = make(map[string]time.Time)
	}
	if last, exists := s.quotaSyncAt[accountID]; exists && now.Sub(last) < quotaCalibrationMinGap {
		s.quotaSyncMu.Unlock()
		return
	}
	s.quotaSyncAt[accountID] = now
	parent := s.quotaSyncCtx
	if parent == nil {
		parent = context.Background()
	}
	refreshFn := s.RefreshQuota
	s.quotaSyncWG.Go(func() {
		ctx, cancel := context.WithTimeout(parent, quotaCalibrationTime)
		defer cancel()
		if err := refreshFn(ctx, accountID); err != nil && parent.Err() == nil {
			log.Printf("pi-codex: background quota calibration for %s failed: %v", accountID, err)
		}
	})
	s.quotaSyncMu.Unlock()
}

func progressiveBackoff(steps []time.Duration, failures int) time.Duration {
	if len(steps) == 0 {
		return time.Minute
	}
	idx := max(failures-1, 0)
	if idx >= len(steps) {
		idx = len(steps) - 1
	}
	return steps[idx]
}

func (s *Service) cooldownAndRecord(accountID, model string, upstreamErr *upstream.Error, latency time.Duration) {
	category := string(upstreamErr.Kind)
	now := s.now()
	if upstreamErr.Kind == upstream.KindQuota && len(upstreamErr.Header) > 0 {
		s.applyRateLimitUpdate(accountID, model, upstream.ParseRateLimitHeaders(upstreamErr.Header, now))
	}
	s.Pool.RecordFailure(accountID, category, upstreamErr.StatusCode, latency, upstreamErr.Diagnostic())
	failures := s.Pool.ConsecutiveFailures(accountID)
	until, diagnostic, estimated := s.failureCooldown(accountID, upstreamErr, now, failures)
	_ = s.Pool.SetGenerationCooldown(accountID, category, until, diagnostic, estimated, model)
	log.Printf("pi-codex: account %s %s failure (%s), cooling until %s", accountID, category, diagnostic, until.Format(time.RFC3339))
	if upstreamErr.Kind == upstream.KindQuota {
		s.triggerQuotaCalibration(accountID)
	}
}

func (s *Service) failureCooldown(accountID string, upstreamErr *upstream.Error, now time.Time, failures int) (time.Time, string, bool) {
	diagnostic := upstreamErr.Diagnostic()
	var until time.Time
	estimated := false
	switch {
	case upstreamErr.Kind == upstream.KindAuth && upstreamErr.Transport != nil && oauth.IsTerminalRefreshError(upstreamErr.Transport):
		// The refresh token is dead; retrying it every 5 minutes is pointless.
		diagnostic = "refresh token invalid; sign in again"
		until = now.Add(24 * time.Hour)
	case upstreamErr.HasServerCooldownHint():
		until = upstreamErr.CooldownUntil(now)
	case upstreamErr.Kind == upstream.KindQuota:
		estimated = true
		if account, ok := s.Pool.Get(accountID); ok && account.Quota != nil && account.Quota.IsExhausted() {
			if reset, hasReset := account.Quota.BlockingReset(now); hasReset {
				until = reset
				diagnostic += " [cached-quota]"
			}
		}
		if until.IsZero() {
			var delay time.Duration
			if upstreamErr.UsageLimit {
				delay = progressiveBackoff([]time.Duration{10 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour}, failures)
			} else {
				delay = progressiveBackoff([]time.Duration{time.Minute, 3 * time.Minute, 10 * time.Minute, 30 * time.Minute}, failures)
			}
			until = now.Add(delay)
			diagnostic += " [backoff]"
		}
	case upstreamErr.Kind == upstream.KindTransient:
		delay := progressiveBackoff([]time.Duration{time.Minute, 3 * time.Minute, 10 * time.Minute, 30 * time.Minute}, failures)
		until = now.Add(delay)
	case upstreamErr.Kind == upstream.KindAccount && upstreamErr.Transport != nil:
		delay := progressiveBackoff([]time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute}, failures)
		until = now.Add(delay)
	default:
		until = upstreamErr.CooldownUntil(now)
	}
	return until, diagnostic, estimated
}

func classifyUnexpected(err error) *upstream.Error {
	var upstreamErr *upstream.Error
	if errors.As(err, &upstreamErr) {
		return upstreamErr
	}
	return upstream.TransportError(err)
}

func validAffinityIDs(sessionID, clientRequestID string) bool {
	return upstream.ValidateAffinityID(sessionID) && upstream.ValidateAffinityID(clientRequestID)
}

func callerCancellation(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled)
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

func (input ProxyInput) pin() string {
	if input.SessionID == "" || input.KeyID == "" {
		return input.SessionID
	}
	return input.KeyID + "\x00" + input.SessionID
}

// proxyMode is what differs between the Responses and Chat Completions
// endpoints: how a committed stream is rendered and how a final response
// object is converted for non-stream clients.
type proxyMode struct {
	endpoint string
	stream   func(ctx context.Context, w http.ResponseWriter, body io.ReadCloser) (StreamOutcome, error)
	render   func(response map[string]any) any
}

type responseAttempt struct {
	response *http.Response
	token    string
	err      error
}

func (s *Service) openResponse(ctx context.Context, accountID string, request upstream.Request, writer *streamWriter) responseAttempt {
	open := func() responseAttempt {
		var token string
		var err error
		if request.AccessToken == "" {
			token, err = s.Pool.EnsureFreshToken(ctx, accountID, 3*time.Minute, s.Refresh)
		} else {
			token, err = s.Pool.ForceRefreshToken(ctx, accountID, request.AccessToken, s.Refresh)
		}
		if err != nil {
			return responseAttempt{err: &upstream.Error{Kind: upstream.KindAuth, StatusCode: http.StatusUnauthorized, Transport: err}}
		}
		if err := ctx.Err(); err != nil {
			return responseAttempt{err: err}
		}
		request.AccessToken = token
		response, err := s.Upstream.Responses(ctx, request)
		return responseAttempt{response: response, token: token, err: err}
	}
	if writer.heartbeat == nil {
		return open()
	}
	ready := make(chan responseAttempt)
	go func() {
		opened := open()
		select {
		case ready <- opened:
		case <-ctx.Done():
			if opened.response != nil {
				_ = opened.response.Body.Close()
			}
		}
	}()
	for {
		select {
		case opened := <-ready:
			return opened
		case <-writer.heartbeat:
			if err := writeKeepAlive(writer); err != nil {
				return responseAttempt{err: err}
			}
		case <-ctx.Done():
			return responseAttempt{err: ctx.Err()}
		}
	}
}

func formatUUIDv4(buf [16]byte) string {
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	text := hex.EncodeToString(buf[:])
	return text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:32]
}

func newRequestUUID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return formatUUIDv4(buf)
}

// accountScopedSessionID derives a stable, RFC 4122-shaped UUID per
// (account, key, session) so multi-turn conversations keep session affinity on
// the same account without leaking raw client/prefix strings or linking two
// accounts during failover.
func accountScopedSessionID(accountID, keyID, sessionID string) string {
	if sessionID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("session\x00" + accountID + "\x00" + keyID + "\x00" + sessionID))
	var buf [16]byte
	copy(buf[:], sum[:16])
	return formatUUIDv4(buf)
}

func accountScopedCacheKey(accountID, baseKey string) string {
	if baseKey == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("cache\x00" + accountID + "\x00" + baseKey))
	return hex.EncodeToString(sum[:])
}

func (s *Service) tryAccount(ctx context.Context, account pool.AccountSnapshot, model string, request upstream.Request, writer *streamWriter, consume func(io.ReadCloser) (StreamOutcome, error)) (StreamOutcome, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	request.Proxy = account.Proxy
	for {
		request.ClientRequestID = newRequestUUID()
		opened := s.openResponse(ctx, account.ID, request, writer)
		callErr := opened.err
		var result StreamOutcome
		if callErr == nil {
			s.applyRateLimitUpdate(account.ID, model, upstream.ParseRateLimitHeaders(opened.response.Header, s.now()))
			result, callErr = consume(opened.response.Body)
			if result.RateLimit != nil {
				s.applyRateLimitUpdate(account.ID, model, result.RateLimit)
			}
			if result.Failure != nil {
				callErr = result.Failure
			}
		}
		canRefresh := request.AccessToken == "" && opened.token != "" && upstream.IsKind(callErr, upstream.KindAuth)
		if !canRefresh || writer.committed || writer.writeErr != nil || ctx.Err() != nil {
			return result, callErr
		}
		request.AccessToken = opened.token
	}
}

func (s *Service) waitCooldown(ctx context.Context, writer *streamWriter, allowed []string) (bool, error) {
	until, changed, cooling := s.Pool.CooldownStatus(allowed...)
	delay := until.Sub(s.now())
	if !cooling || delay > s.MaxCooldownWait {
		return false, nil
	}
	deadline := time.Now().Add(s.MaxCooldownWait)
	if changed == nil {
		deadline = time.Now().Add(delay + 10*time.Millisecond)
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return changed == nil, nil
		case <-changed:
			until, changed, cooling = s.Pool.CooldownStatus(allowed...)
			if !cooling {
				return true, nil
			}
			if until.Sub(s.now()) > time.Until(deadline) {
				return false, nil
			}
		case <-writer.heartbeat:
			if err := writeKeepAlive(writer); err != nil {
				return false, err
			}
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// proxy runs one downstream request through account selection, failover, and
// streaming or aggregation, and records it in the request journal.
func (s *Service) proxy(ctx context.Context, w http.ResponseWriter, input ProxyInput, downstream map[string]any, payload []byte, stream bool, mode proxyMode) {
	ctx, trace, payload, baseCacheKey := s.beginTrace(ctx, mode.endpoint, stream, input, downstream, payload)
	sw := &statusWriter{ResponseWriter: w}
	defer func() { s.finishTrace(trace, sw.status) }()
	writer := &streamWriter{statusWriter: sw}
	if stream && s.KeepAliveInterval > 0 {
		ticker := time.NewTicker(s.KeepAliveInterval)
		defer ticker.Stop()
		writer.heartbeat = ticker.C
	}
	consume := func(body io.ReadCloser) (StreamOutcome, error) {
		if stream {
			return mode.stream(ctx, writer, body)
		}
		result, err := AggregateResponsesStreamWithIdle(ctx, body, s.UpstreamIdleTimeout)
		if err != nil && !callerCancellation(ctx, err) {
			failure := upstream.TransportError(err)
			failure.StatusCode = http.StatusBadGateway
			return StreamOutcome{RateLimit: result.RateLimit}, failure
		}
		return StreamOutcome(result), err
	}
	baseRequest := upstream.Request{
		Payload:          payload,
		ErrorBodyTimeout: s.UpstreamIdleTimeout,
	}
	pin := input.pin()
	model, _ := downstream["model"].(string)
	var lastErr error = pool.ErrNoAvailableAccounts
	var quotaFailure *upstream.Error
	var previousAccount string
	tried := make(map[string]bool)
	waited := false
	remaining := s.RetryBudget
	for remaining > 0 {
		for remaining > 0 {
			if ctx.Err() != nil {
				trace.setOutcomeFromError(ctx.Err())
				return
			}
			account, release, err := s.Pool.AcquireInFlight(pin, input.Selection, tried)
			if err != nil {
				break
			}
			s.Pool.RecordSwitch(previousAccount, account.ID)
			previousAccount = account.ID
			trace.attempt(account)
			attemptReq := baseRequest
			attemptReq.SessionID = accountScopedSessionID(account.ID, input.KeyID, input.SessionID)
			if baseCacheKey != "" {
				if scoped, scopeErr := upstream.SetPromptCacheKey(payload, accountScopedCacheKey(account.ID, baseCacheKey)); scopeErr == nil {
					attemptReq.Payload = scoped
				}
			}
			started := time.Now()
			result, err := s.tryAccount(ctx, account, model, attemptReq, writer, consume)
			latency := time.Since(started)
			if err == nil {
				usage, _ := result.Response["usage"].(map[string]any)
				s.Pool.RecordGenerationSuccess(account.ID, latency, int64FromAny(usage["input_tokens"]), int64FromAny(usage["output_tokens"]))
				release()
				trace.setStreamOutcome(result, nil)
				if !stream {
					writeJSON(sw, http.StatusOK, mode.render(result.Response))
				}
				return
			}
			release()
			if writer.writeErr != nil || callerCancellation(ctx, err) {
				trace.setOutcomeFromError(err)
				return
			}
			failure := classifyUnexpected(err)
			if failure.Kind == upstream.KindClient {
				s.Pool.RecordFailure(account.ID, "client", failure.StatusCode, latency, failure.Diagnostic())
				trace.setOutcomeFromError(failure)
				writer.writeFailure(failure, 0)
				return
			}
			s.cooldownAndRecord(account.ID, model, failure, latency)
			s.Pool.UnpinSession(pin, account.ID)
			if writer.committed {
				trace.setStreamOutcome(result, failure)
				return
			}
			trace.failover(account, failure)
			tried[account.ID] = true
			switch failure.Kind {
			case upstream.KindQuota:
				quotaFailure = failure
			case upstream.KindTransient:
				remaining--
			}
			lastErr = failure
		}
		if remaining > 0 && !waited && s.MaxCooldownWait > 0 && !writer.committed && writer.writeErr == nil && ctx.Err() == nil {
			ready, err := s.waitCooldown(ctx, writer, input.Selection.Accounts)
			if err != nil {
				trace.setOutcomeFromError(err)
				return
			}
			if ready {
				waited = true
				clear(tried)
				continue
			}
		}
		break
	}
	if quotaFailure != nil && !upstream.IsKind(lastErr, upstream.KindTransient) {
		lastErr = quotaFailure
	}
	trace.setOutcomeFromError(lastErr)
	var retryAfter int
	if until, ok := s.Pool.EarliestEnabledCooldownEnd(input.Selection.Accounts...); ok {
		retryAfter = retryAfterSeconds(time.Until(until))
	}
	writer.writeFailure(poolExhaustedError(lastErr), retryAfter)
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

func poolExhaustedError(err error) *upstream.Error {
	if upstreamErr, ok := errors.AsType[*upstream.Error](err); ok {
		if upstreamErr.Kind == upstream.KindQuota {
			limited := *upstreamErr
			limited.StatusCode = http.StatusTooManyRequests
			return &limited
		}
		if upstreamErr.Kind == upstream.KindTransient && upstreamErr.StatusCode >= 500 && upstreamErr.Transport == nil {
			return upstreamErr
		}
		if upstreamErr.StatusCode == http.StatusBadGateway {
			return &upstream.Error{
				StatusCode: http.StatusBadGateway,
				Body:       []byte(`{"error":{"message":"upstream stream ended before a terminal response event","type":"server_error"}}`),
			}
		}
	}
	return &upstream.Error{
		StatusCode: http.StatusServiceUnavailable,
		Body:       []byte(`{"error":{"message":"no upstream account is currently available","type":"server_error","code":"no_available_account"}}`),
	}
}

func retryAfterSeconds(delay time.Duration) int {
	if delay <= 0 {
		return 0
	}
	seconds := int(delay / time.Second)
	if delay%time.Second != 0 {
		seconds++
	}
	return seconds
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

func (writer *streamWriter) writeFailure(upstreamErr *upstream.Error, retryAfter int) {
	if writer.committed {
		return
	}
	if writer.status != 0 {
		_ = writeSSEError(writer, upstreamErr.SSEPayload(retryAfter))
		return
	}
	if retryAfter > 0 {
		writer.Header().Set("Retry-After", fmt.Sprint(retryAfter))
	}
	writeVerbatimUpstreamError(writer.statusWriter, upstreamErr)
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
	_ = s.Pool.ClearNonQuotaCooldown(account.ID)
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
	selection.Strategy = pool.StrategyRoundRobin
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
// hidden; server order is preserved.
func ConvertModelsList(body []byte) []byte {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return body
	}
	if rawData, hasData := root["data"]; hasData {
		var entries []map[string]json.RawMessage
		if json.Unmarshal(rawData, &entries) != nil || len(entries) == 0 {
			return body
		}
		for _, entry := range entries {
			if entry == nil {
				continue
			}
			for key, value := range modelContextFields(entry) {
				entry[key] = value
			}
		}
		updated, err := json.Marshal(entries)
		if err != nil {
			return body
		}
		root["data"] = updated
		encoded, err := json.Marshal(root)
		if err != nil {
			return body
		}
		return encoded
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

func modelContextFields(entry map[string]json.RawMessage) map[string]json.RawMessage {
	var limit map[string]json.RawMessage
	decodeModelField(entry, "limit", &limit)
	if limit == nil {
		limit = make(map[string]json.RawMessage)
	}
	var window, inputLimit int64
	decodeModelField(entry, "max_context_window", &window)
	if window <= 0 {
		decodeModelField(entry, "context_window", &window)
	}
	if window <= 0 {
		decodeModelField(entry, "context_length", &window)
	}
	if window <= 0 {
		decodeModelField(limit, "context", &window)
	}
	decodeModelField(entry, "max_input_tokens", &inputLimit)
	if window <= 0 {
		window = inputLimit
	}
	if window <= 0 || window > defaultContextWindow {
		window = defaultContextWindow
	}
	rawWindow, _ := json.Marshal(window)
	fields := map[string]json.RawMessage{
		"context_window":     rawWindow,
		"max_context_window": rawWindow,
		"context_length":     rawWindow,
		"max_input_tokens":   rawWindow,
	}
	if inputLimit > 0 && inputLimit < window {
		fields["max_input_tokens"] = entry["max_input_tokens"]
	}
	limit["context"] = rawWindow
	fields["limit"], _ = json.Marshal(limit)
	return fields
}

// addModelMetadata exposes the SIWC context window, reasoning levels, and input
// modalities in the field names common OpenAI-compatible clients read
// (OpenAI/LiteLLM style, OpenCode/models.dev style, and Codex style).
func addModelMetadata(model map[string]any, entry map[string]json.RawMessage, defaultLevel string) {
	for key, value := range modelContextFields(entry) {
		model[key] = value
	}
	for _, key := range []string{"service_tiers", "additional_speed_tiers", "supported_service_tiers"} {
		if value, present := entry[key]; present {
			model[key] = value
		}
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
	contextFields := modelContextFields(nil)
	for _, id := range ids {
		model := map[string]any{"id": id, "object": "model", "created": now, "owned_by": "openai"}
		for key, value := range contextFields {
			model[key] = value
		}
		data = append(data, model)
	}
	encoded, _ := json.Marshal(map[string]any{"object": "list", "data": data})
	return encoded
}
