package upstream

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrorKind is the failover classification for an upstream failure.
type ErrorKind string

const (
	KindAuth      ErrorKind = "auth"
	KindQuota     ErrorKind = "quota"
	KindTransient ErrorKind = "transient"
	KindClient    ErrorKind = "client"
	// KindAccount marks account-level non-retryable-on-this-account failures
	// (user not eligible, missing scope, policy rejection). Fail over to
	// another account without touching the token.
	KindAccount ErrorKind = "account"
)

// Error is a classified upstream failure. Body is truncated and is intended
// for verbatim forwarding of client errors, not for logs.
type Error struct {
	Kind       ErrorKind
	StatusCode int
	Body       []byte
	Header     http.Header
	Transport  error
	RetryAfter time.Duration
	ResetAt    time.Time
	HintSource string
	UsageLimit bool
	Reason     string
}

// HasServerCooldownHint reports whether upstream supplied an explicit retry
// delay or reset timestamp rather than leaving the gateway to guess.
func (e *Error) HasServerCooldownHint() bool {
	return e != nil && (e.RetryAfter > 0 || !e.ResetAt.IsZero())
}

// RateLimitWindow is a single usage window parsed from upstream headers or SSE
// rate_limits.updated events.
type RateLimitWindow struct {
	UsedPercent        float64
	HasUsedPercent     bool
	LimitWindowSeconds int64
	ResetAfterSeconds  int64
	ResetAt            time.Time
}

// RateLimitUpdate carries live primary/secondary window telemetry returned by
// upstream responses.
type RateLimitUpdate struct {
	Primary   *RateLimitWindow
	Secondary *RateLimitWindow
}

func (e *Error) Error() string {
	if e == nil {
		return "upstream error"
	}
	if e.Transport != nil {
		return "upstream transport error: " + e.Transport.Error()
	}
	message := strings.TrimSpace(string(e.Body))
	if len(message) > 240 {
		message = message[:240]
	}
	if message == "" {
		message = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("upstream HTTP %d: %s", e.StatusCode, message)
}

// Unwrap preserves the underlying transport error so errors.Is/As can still
// observe context.Canceled and context.DeadlineExceeded through Error.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Transport
}

// Diagnostic is intentionally free of upstream response-body content. Body is
// reserved for verbatim client-error forwarding and may contain secrets or
// account-specific details that must never enter persistent diagnostics.
func (e *Error) Diagnostic() string {
	if e == nil {
		return "upstream error"
	}
	if e.Transport != nil {
		if e.Kind == KindAccount {
			return "upstream account proxy error"
		}
		return "upstream transport error"
	}
	suffix := ""
	if e.Reason != "" {
		// Render words so long codes aren't mistaken for opaque credentials by the pool.
		suffix = ", " + strings.ReplaceAll(e.Reason, "_", " ")
	}
	if e.HintSource != "" {
		suffix += ", " + e.HintSource
	}
	if e.StatusCode != 0 {
		return fmt.Sprintf("upstream HTTP %d (%s%s)", e.StatusCode, e.Kind, suffix)
	}
	return fmt.Sprintf("upstream %s error%s", e.Kind, suffix)
}

func (e *Error) SSEPayload(retryAfter int) []byte {
	var root map[string]any
	if !IsHTMLResponse(e.Header, e.Body) {
		_ = json.Unmarshal(e.Body, &root)
	}
	details := extractErrorObject("", root)
	if details == nil {
		details = make(map[string]any)
	}
	fallback := "server_error"
	switch e.Kind {
	case KindClient:
		fallback = "invalid_request_error"
	case KindQuota:
		fallback = "rate_limit_exceeded"
	}
	code := cmp.Or(firstString(details, "code", "type", "error"), fallback)
	message := cmp.Or(firstString(details, "message", "error_description", "detail"), http.StatusText(e.StatusCode), "upstream request failed")
	details["code"] = code
	details["message"] = message
	details["type"] = cmp.Or(firstString(details, "type"), fallback)
	event := map[string]any{"type": "error", "code": code, "message": message, "status": e.StatusCode, "error": details}
	if param, ok := details["param"]; ok {
		event["param"] = param
	}
	if retryAfter > 0 {
		event["retry_after"] = retryAfter
	}
	encoded, _ := json.Marshal(event)
	return encoded
}

// IsKind reports whether err is an upstream Error of kind.
func IsKind(err error, kind ErrorKind) bool {
	var upstreamErr *Error
	return errors.As(err, &upstreamErr) && upstreamErr.Kind == kind
}

// TransportError classifies a network/proxy failure. Configured proxies never
// fall back to direct egress, so their dial errors also land here.
func TransportError(err error) *Error {
	return &Error{Kind: KindTransient, Transport: err, Header: make(http.Header)}
}

// TransportErrorFor classifies a transport failure with egress awareness.
// Explicit per-account proxy failures are isolated as KindAccount so a dead
// proxy on one account does not exhaust the shared transient retry budget.
func TransportErrorFor(err error, hasProxy bool) *Error {
	if hasProxy && isProxyEgressError(err) {
		return &Error{Kind: KindAccount, Transport: err, Header: make(http.Header)}
	}
	return TransportError(err)
}

func isProxyEgressError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "egress:") ||
		strings.Contains(text, "proxyconnect") ||
		strings.Contains(text, "error connecting to proxy") ||
		strings.Contains(text, "socks")
}

// ClassifyHTTP implements the exact SIWC failover classes from the design.
func ClassifyHTTP(status int, body []byte, header http.Header) *Error {
	lower := strings.ToLower(string(body))
	var payload any
	_ = json.Unmarshal(body, &payload)
	root, _ := payload.(map[string]any)
	object := extractErrorObject("", root)
	kind := KindClient
	switch {
	case status == http.StatusTooManyRequests || hasSubscriptionLimitCode(lower) || hasQuotaError(object):
		kind = KindQuota
	case hasAccountErrorCode(lower, object):
		kind = KindAccount
	case status == http.StatusUnauthorized || strings.Contains(lower, "subscription_sharing_invalid_user"):
		kind = KindAuth
	case status == http.StatusForbidden && isAccountForbidden(body, header, root):
		kind = KindAccount
	case status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout || status >= 500 ||
		strings.Contains(lower, "subscription_sharing_usage_unavailable"):
		kind = KindTransient
	}
	now := time.Now()
	reset, delay, hintSource := resolveCooldownHints(payload, header, object, now)
	return &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       append([]byte(nil), body...),
		Header:     header.Clone(),
		RetryAfter: delay,
		ResetAt:    reset,
		HintSource: hintSource,
		UsageLimit: kind == KindQuota && isExplicitUsageLimit(lower, object),
		Reason:     accountReason(kind, object, header, body),
	}
}

// Only fixed diagnostics may enter account state. Never copy a free-form
// message or infer a suspension from a generic 403 or an HTML response.
func accountReason(kind ErrorKind, object map[string]any, header http.Header, body []byte) string {
	if kind != KindAccount {
		return ""
	}
	if header.Get("Cf-Mitigated") == "challenge" {
		return "edge_challenge"
	}
	if IsHTMLResponse(header, body) {
		return "html_response"
	}
	return knownAccountCode(object)
}

func knownAccountCode(object map[string]any) string {
	for _, key := range []string{"code", "type"} {
		switch code := strings.ToLower(firstString(object, key)); code {
		case "account_deactivated", "account_disabled", "account_suspended", "account_banned", "organization_deactivated",
			"permission_denied", "permission_denied_error", "insufficient_permissions",
			"subscription_sharing_user_not_eligible", "subscription_sharing_user_unavailable",
			"chatpass_v2_scope_not_authorized", "chatpass_v2_invalid_authorization_context", "unsupported_country_region_territory":
			return code
		}
	}
	return ""
}

func hasAccountErrorCode(lower string, object map[string]any) bool {
	return knownAccountCode(object) != "" ||
		strings.Contains(lower, "subscription_sharing_user_not_eligible") ||
		strings.Contains(lower, "subscription_sharing_user_unavailable") ||
		strings.Contains(lower, "chatpass_v2_scope_not_authorized") ||
		strings.Contains(lower, "chatpass_v2_invalid_authorization_context") ||
		strings.Contains(lower, "unsupported_country_region_territory")
}

func isExplicitUsageLimit(lower string, object map[string]any) bool {
	if hasSubscriptionLimitCode(lower) {
		return true
	}
	for _, key := range []string{"code", "type", "error"} {
		switch strings.ToLower(firstString(object, key)) {
		case "usage_limit_reached", "usage_limit_exceeded", "insufficient_quota", "quota_exceeded", "billing_hard_limit_reached":
			return true
		}
	}
	message := strings.ToLower(firstString(object, "message", "error_description", "detail", "error"))
	return strings.Contains(message, "subscription sharing usage limit") ||
		strings.Contains(message, "you've hit your usage limit") ||
		strings.Contains(message, "you have reached your usage limit") ||
		strings.Contains(message, "you exceeded your current quota") ||
		strings.Contains(message, "quota exhausted")
}

func hasSubscriptionLimitCode(text string) bool {
	return strings.Contains(text, "subscription_sharing_usage_limit_exceeded") ||
		strings.Contains(text, "subscription_sharing_workplace_individual_usage_limit_exceeded")
}

func hasQuotaError(object map[string]any) bool {
	for _, key := range []string{"code", "type", "error"} {
		switch strings.ToLower(firstString(object, key)) {
		case "usage_limit_reached", "usage_limit_exceeded", "rate_limit_exceeded", "insufficient_quota", "quota_exceeded", "billing_hard_limit_reached", "too_many_requests":
			return true
		}
	}
	message := strings.ToLower(firstString(object, "message", "error_description", "detail", "error"))
	return strings.Contains(message, "subscription sharing usage limit") ||
		strings.Contains(message, "you've hit your usage limit") ||
		strings.Contains(message, "you have reached your usage limit") ||
		strings.Contains(message, "you exceeded your current quota") ||
		strings.Contains(message, "quota exhausted") || strings.Contains(message, "rate limit reached")
}

func isAccountForbidden(body []byte, header http.Header, object map[string]any) bool {
	// A Cloudflare challenge or HTML error page on a 403 means the account's
	// egress IP is blocked at the edge, not that the request is malformed.
	if header.Get("Cf-Mitigated") == "challenge" || IsHTMLResponse(header, body) {
		return true
	}
	_, hasDetail := object["detail"]
	_, hasError := object["error"]
	return hasDetail && !hasError
}

// IsHTMLResponse reports whether an upstream response is an HTML page rather
// than an API payload, either by content type or by leading markup. Edge
// blocks (Cloudflare challenge pages, nginx error pages) are HTML.
func IsHTMLResponse(header http.Header, body []byte) bool {
	if strings.Contains(header.Get("Content-Type"), "text/html") {
		return true
	}
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && trimmed[0] == '<'
}

func parseRetryAfterMs(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	ms := numericSeconds(value)
	if ms > 0 && ms < float64(math.MaxInt64)/float64(time.Millisecond) {
		return time.Duration(ms * float64(time.Millisecond))
	}
	return 0
}

// parseDurationHeader parses OpenAI rate-limit reset strings such as "250ms",
// "6m30s", "1h2m3s", "2d3h", or plain numeric seconds.
func parseDurationHeader(raw string) time.Duration {
	value := strings.TrimSpace(strings.ToLower(raw))
	if value == "" {
		return 0
	}
	if delay := positiveDelay(value); delay > 0 {
		return delay
	}
	var total time.Duration
	if dIdx := strings.IndexByte(value, 'd'); dIdx > 0 {
		days, err := strconv.ParseFloat(value[:dIdx], 64)
		if err != nil || days < 0 || days > 366 {
			return 0
		}
		total += time.Duration(days * float64(24*time.Hour))
		value = value[dIdx+1:]
		if value == "" {
			return total
		}
	}
	if parsed, err := time.ParseDuration(value); err == nil && parsed > 0 {
		return total + parsed
	}
	return 0
}

var (
	messageRetryClausePattern = regexp.MustCompile(`(?i)(?:try again|retry)\s+(?:in|after)\s+([0-9a-zA-Z.,\s]{1,64})`)
	messageDurationUnitRe     = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*(milliseconds?|msecs?|ms|seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d)\b`)
)

func parseMessageDelay(message string) time.Duration {
	clause := messageRetryClausePattern.FindStringSubmatch(message)
	if len(clause) < 2 {
		return 0
	}
	matches := messageDurationUnitRe.FindAllStringSubmatch(clause[1], -1)
	if len(matches) == 0 {
		return 0
	}
	var total time.Duration
	for _, m := range matches {
		n, err := strconv.ParseFloat(m[1], 64)
		if err != nil || n <= 0 {
			continue
		}
		var unit time.Duration
		switch strings.ToLower(m[2]) {
		case "ms", "msec", "msecs", "millisecond", "milliseconds":
			unit = time.Millisecond
		case "s", "sec", "secs", "second", "seconds":
			unit = time.Second
		case "m", "min", "mins", "minute", "minutes":
			unit = time.Minute
		case "h", "hr", "hrs", "hour", "hours":
			unit = time.Hour
		case "d", "day", "days":
			unit = 24 * time.Hour
		}
		if unit == 0 || n > 366*24*3600 {
			continue
		}
		total += time.Duration(n * float64(unit))
	}
	return total
}

func parseUsedPercent(value any) (float64, bool) {
	percent, ok := value.(float64)
	if text, isString := value.(string); isString {
		var err error
		percent, err = strconv.ParseFloat(strings.TrimSpace(text), 64)
		ok = err == nil
	}
	if ok && percent >= 0 && percent <= 100 {
		return percent, true
	}
	return 0, false
}

// ParseRateLimitHeaders extracts live ChatGPT/Codex usage windows from HTTP
// response headers when present.
func ParseRateLimitHeaders(header http.Header, now time.Time) *RateLimitUpdate {
	if len(header) == 0 {
		return nil
	}
	parseWindow := func(prefix string) *RateLimitWindow {
		usedRaw := strings.TrimSpace(header.Get(prefix + "-used-percent"))
		resetAtRaw := strings.TrimSpace(header.Get(prefix + "-reset-at"))
		resetAfterRaw := strings.TrimSpace(header.Get(prefix + "-reset-after-seconds"))
		windowSecsRaw := strings.TrimSpace(header.Get(prefix + "-window-minutes"))
		if usedRaw == "" && resetAtRaw == "" && resetAfterRaw == "" {
			return nil
		}
		window := &RateLimitWindow{}
		if usedRaw != "" {
			window.UsedPercent, window.HasUsedPercent = parseUsedPercent(usedRaw)
			if !window.HasUsedPercent {
				return nil
			}
		}
		if mins := numericSeconds(windowSecsRaw); mins > 0 && mins <= 366*24*60 {
			window.LimitWindowSeconds = int64(mins * 60)
		}
		if delay := positiveDelay(resetAfterRaw); delay > 0 {
			window.ResetAfterSeconds = int64(delay / time.Second)
			window.ResetAt = now.Add(delay)
		}
		if at := parseResetValue(resetAtRaw); !at.IsZero() {
			window.ResetAt = at
		}
		if !window.HasUsedPercent && window.ResetAt.IsZero() {
			return nil
		}
		return window
	}
	primary := parseWindow("x-codex-primary")
	secondary := parseWindow("x-codex-secondary")
	if primary == nil && secondary == nil {
		return nil
	}
	return &RateLimitUpdate{Primary: primary, Secondary: secondary}
}

// ParseRateLimitEvent extracts live usage windows from an SSE
// rate_limits.updated event payload.
func ParseRateLimitEvent(data []byte, now time.Time) *RateLimitUpdate {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		return nil
	}
	source := root
	if nested, ok := root["rate_limits"].(map[string]any); ok {
		source = nested
	} else if nested, ok := root["rate_limit"].(map[string]any); ok {
		source = nested
	}
	parseWindow := func(keys ...string) *RateLimitWindow {
		for _, key := range keys {
			raw, ok := source[key].(map[string]any)
			if !ok || raw == nil {
				continue
			}
			window := &RateLimitWindow{}
			if value, present := raw["used_percent"]; present {
				window.UsedPercent, window.HasUsedPercent = parseUsedPercent(value)
				if !window.HasUsedPercent {
					continue
				}
			}
			mins := cmp.Or(numericSeconds(raw["window_duration_mins"]), numericSeconds(raw["window_minutes"]))
			if mins > 0 && mins <= 366*24*60 {
				window.LimitWindowSeconds = int64(mins * 60)
			} else if secs := numericSeconds(raw["limit_window_seconds"]); secs > 0 && secs <= 366*24*3600 {
				window.LimitWindowSeconds = int64(secs)
			}
			if delay := cmp.Or(positiveDelay(raw["resets_in_seconds"]), positiveDelay(raw["reset_after_seconds"])); delay > 0 {
				window.ResetAfterSeconds = int64(delay / time.Second)
				window.ResetAt = now.Add(delay)
			}
			for _, rk := range []string{"resets_at", "reset_at"} {
				if at := parseResetValue(raw[rk]); !at.IsZero() {
					window.ResetAt = at
					break
				}
			}
			if window.HasUsedPercent || !window.ResetAt.IsZero() {
				return window
			}
		}
		return nil
	}
	primary := parseWindow("primary", "primary_window")
	secondary := parseWindow("secondary", "secondary_window")
	if primary == nil && secondary == nil {
		return nil
	}
	return &RateLimitUpdate{Primary: primary, Secondary: secondary}
}

func headerCooldownHints(header http.Header, now time.Time, allowFallback bool) (time.Time, time.Duration, string) {
	if len(header) == 0 {
		return time.Time{}, 0, ""
	}
	var reset time.Time
	var delay time.Duration
	source := ""

	retryAfter := strings.TrimSpace(header.Get("Retry-After"))
	if at, err := http.ParseTime(retryAfter); err == nil && at.After(now) {
		reset = at
		source = "retry-after"
	} else if seconds := positiveDelay(retryAfter); seconds > 0 {
		delay = seconds
		source = "retry-after"
	}
	if ms := parseRetryAfterMs(header.Get("Retry-After-Ms")); ms > delay {
		delay = ms
		source = "retry-after-ms"
	}
	var fallbackDelay time.Duration
	for _, resource := range []string{"requests", "tokens"} {
		duration := parseDurationHeader(header.Get("x-ratelimit-reset-" + resource))
		remaining, err := strconv.ParseFloat(header.Get("x-ratelimit-remaining-"+resource), 64)
		if err != nil {
			fallbackDelay = max(fallbackDelay, duration)
		} else if remaining <= 0 && duration > delay {
			delay = duration
			source = "x-ratelimit"
		}
	}
	for _, name := range []string{"x-ratelimit-reset", "ratelimit-reset"} {
		raw := strings.TrimSpace(header.Get(name))
		if raw == "" {
			continue
		}
		if secs := numericSeconds(raw); secs > 1e9 {
			if at := parseResetValue(raw); at.After(now) && at.After(reset) {
				reset = at
				if source == "" {
					source = "x-ratelimit"
				}
			}
		} else if d := parseDurationHeader(raw); d > delay {
			delay = d
			source = "x-ratelimit"
		}
	}
	if codex := ParseRateLimitHeaders(header, now); codex != nil {
		var blocked time.Time
		var earliest time.Time
		for _, window := range []*RateLimitWindow{codex.Primary, codex.Secondary} {
			if window == nil || !window.ResetAt.After(now) {
				continue
			}
			if window.HasUsedPercent {
				if window.UsedPercent >= 100 && window.ResetAt.After(blocked) {
					blocked = window.ResetAt
				}
			} else if earliest.IsZero() || window.ResetAt.Before(earliest) {
				earliest = window.ResetAt
			}
		}
		chosen := blocked
		if chosen.IsZero() && allowFallback && delay == 0 && reset.IsZero() {
			chosen = earliest
		}
		if chosen.After(now) && chosen.After(reset) {
			reset = chosen
			source = "x-codex"
		}
	}
	if allowFallback && delay == 0 && reset.IsZero() && fallbackDelay > 0 {
		return time.Time{}, fallbackDelay, "x-ratelimit"
	}
	return reset, delay, source
}

func resolveCooldownHints(payload any, header http.Header, object map[string]any, now time.Time) (time.Time, time.Duration, string) {
	bodyReset, bodyDelay, bodySource := cooldownHints(payload, now)
	hdrReset, hdrDelay, hdrSource := headerCooldownHints(header, now, bodyReset.IsZero() && bodyDelay == 0)

	reset := bodyReset
	delay := bodyDelay
	source := bodySource

	if hdrReset.After(now) && (reset.IsZero() || hdrReset.After(reset)) {
		reset = hdrReset
		if hdrSource != "" {
			source = hdrSource
		}
	}
	if hdrDelay > delay {
		delay = hdrDelay
		if hdrSource != "" {
			source = hdrSource
		}
	}
	if reset.IsZero() && delay == 0 && object != nil {
		msg := firstString(object, "message", "error_description", "detail")
		if msgDelay := parseMessageDelay(msg); msgDelay > 0 {
			delay = msgDelay
			source = "message"
		}
	}
	return reset, delay, source
}

func windowExhaustion(object map[string]any) (exhausted, known bool) {
	value, hasUsed := object["used_percent"]
	used, _ := parseUsedPercent(value)
	reached, hasReached := object["limit_reached"].(bool)
	allowed, hasAllowed := object["allowed"].(bool)
	return used >= 100 || reached || (hasAllowed && !allowed), hasUsed || hasReached || hasAllowed
}

func cooldownHints(payload any, now time.Time) (time.Time, time.Duration, string) {
	var blockingReset, reset time.Time
	var blockingRelative, relative, retry time.Duration
	var scan func(any)
	scan = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			exhausted, known := windowExhaustion(typed)
			var windowReset time.Time
			var windowDelay time.Duration
			for key, child := range typed {
				switch strings.ToLower(strings.ReplaceAll(key, "_", "")) {
				case "resetat", "resetsat":
					if at := parseResetValue(child); at.After(now) && (windowReset.IsZero() || at.Before(windowReset)) {
						windowReset = at
					}
				case "resetsinseconds", "resetafterseconds":
					windowDelay = max(windowDelay, positiveDelay(child))
				case "retryafter":
					retry = max(retry, positiveDelay(child))
				case "retryafterms":
					if text, ok := child.(string); ok {
						retry = max(retry, parseRetryAfterMs(text))
					} else if ms := numericSeconds(child); ms > 0 && ms < float64(math.MaxInt64)/float64(time.Millisecond) {
						retry = max(retry, time.Duration(ms*float64(time.Millisecond)))
					}
				default:
					scan(child)
				}
			}
			if !windowReset.IsZero() {
				if exhausted && windowReset.After(blockingReset) {
					blockingReset = windowReset
				} else if !known && (reset.IsZero() || windowReset.Before(reset)) {
					reset = windowReset
				}
			} else if exhausted {
				blockingRelative = max(blockingRelative, windowDelay)
			} else if !known && windowDelay > 0 && (relative == 0 || windowDelay < relative) {
				relative = windowDelay
			}
		case []any:
			for _, child := range typed {
				scan(child)
			}
		}
	}
	scan(payload)

	if !blockingReset.IsZero() || blockingRelative > 0 {
		if blockingReset.IsZero() {
			return time.Time{}, max(retry, blockingRelative), "reset_after"
		}
		if blockingRelative > blockingReset.Sub(now) {
			return time.Time{}, max(retry, blockingRelative), "reset_after"
		}
		return blockingReset, retry, "reset_at"
	}
	if relative > 0 && (reset.IsZero() || relative < reset.Sub(now)) {
		return time.Time{}, max(retry, relative), "reset_after"
	}
	if !reset.IsZero() {
		return reset, retry, "reset_at"
	}
	if retry > 0 {
		return time.Time{}, retry, "retry_after"
	}
	return time.Time{}, 0, ""
}

func numericSeconds(value any) float64 {
	if text, ok := value.(string); ok {
		seconds, _ := strconv.ParseFloat(strings.TrimSpace(text), 64)
		return seconds
	}
	seconds, _ := value.(float64)
	return seconds
}

func positiveDelay(value any) time.Duration {
	if seconds := numericSeconds(value); seconds > 0 && seconds < float64(math.MaxInt64)/float64(time.Second) {
		return time.Duration(seconds * float64(time.Second))
	}
	return 0
}

func parseResetValue(value any) time.Time {
	const firstSecondOfYear10000 = 253_402_300_800
	if text, ok := value.(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, text); err == nil {
			return parsed
		}
	}
	seconds := numericSeconds(value)
	if seconds > 1e12 {
		seconds /= 1000
	}
	if seconds > 0 && seconds < firstSecondOfYear10000 {
		return time.UnixMilli(int64(seconds * 1000))
	}
	return time.Time{}
}

// InBandError classifies a Responses API in-band SSE error or response.failed
// terminal object. Unlike HTTP errors, these arrive after a 200 status, so the
// status code is inferred conservatively from standard OpenAI error metadata.
func InBandError(eventType string, data []byte) *Error {
	return inBandError(eventType, data, nil)
}

func inBandError(eventType string, data []byte, header http.Header) *Error {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return &Error{Kind: KindTransient, StatusCode: http.StatusBadGateway, Body: []byte(`{"error":{"message":"upstream stream failed","type":"server_error"}}`), Header: make(http.Header)}
	}
	errorObject := extractErrorObject(eventType, root)
	message := firstString(errorObject, "message", "error_description")
	code := firstString(errorObject, "code", "type", "error")
	typeName := firstString(errorObject, "type")
	if message == "" {
		message = "upstream response failed"
	}
	if code == "" {
		code = typeName
	}
	classification := strings.ToLower(code + " " + typeName + " " + message)
	status := errorStatus(errorObject, root)
	kind := classifyInBand(status, classification, errorObject)
	if status == 0 {
		switch kind {
		case KindAccount:
			status = http.StatusForbidden
		case KindAuth:
			status = http.StatusUnauthorized
		case KindQuota:
			status = http.StatusTooManyRequests
		case KindTransient:
			status = http.StatusServiceUnavailable
		default:
			status = http.StatusBadRequest
		}
	}
	publicError := map[string]any{"message": message, "type": typeName}
	if typeName == "" {
		publicError["type"] = "server_error"
	}
	if code != "" {
		publicError["code"] = code
	}
	body, _ := json.Marshal(map[string]any{"error": publicError})
	reset, delay, hintSource := resolveCooldownHints(root, header, errorObject, time.Now())
	responseHeader := header.Clone()
	if responseHeader == nil {
		responseHeader = make(http.Header)
	}
	responseHeader.Set("Content-Type", "application/json")
	return &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       body,
		Header:     responseHeader,
		ResetAt:    reset,
		RetryAfter: delay,
		HintSource: hintSource,
		UsageLimit: kind == KindQuota && isExplicitUsageLimit(classification, errorObject),
		Reason:     accountReason(kind, errorObject, header, data),
	}
}

func extractErrorObject(eventType string, root map[string]any) map[string]any {
	if eventType == "response.failed" || root["type"] == "response.failed" {
		if response, ok := root["response"].(map[string]any); ok {
			if errorObject, ok := response["error"].(map[string]any); ok {
				return errorObject
			}
		}
	}
	if errorObject, ok := root["error"].(map[string]any); ok {
		return errorObject
	}
	if detail, ok := root["detail"].(map[string]any); ok {
		if object, ok := detail["error"].(map[string]any); ok {
			return object
		}
		return detail
	}
	return root
}

func errorStatus(objects ...map[string]any) int {
	for _, object := range objects {
		for _, key := range []string{"status", "status_code"} {
			if status := intFromAny(object[key]); status >= 400 && status <= 599 {
				return status
			}
		}
	}
	return 0
}

func firstString(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := object[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func intFromAny(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case int64:
		return int(typed)
	case string:
		n, _ := strconv.Atoi(typed)
		return n
	default:
		return 0
	}
}

func classifyInBand(status int, text string, object map[string]any) ErrorKind {
	switch {
	case status == http.StatusTooManyRequests || hasSubscriptionLimitCode(text) || hasQuotaError(object):
		return KindQuota
	case hasAccountErrorCode(text, object):
		return KindAccount
	case status == http.StatusUnauthorized || strings.Contains(text, "subscription_sharing_invalid_user"):
		return KindAuth
	case status < 500 && (strings.HasPrefix(text, "invalid_request_error ") || strings.EqualFold(firstString(object, "type"), "invalid_request_error")):
		return KindClient
	case strings.Contains(text, "authentication") || strings.Contains(text, "invalid_api_key") || strings.Contains(text, "unauthorized"):
		return KindAuth
	case strings.Contains(text, "rate_limit") || strings.Contains(text, "usage_limit") || strings.Contains(text, "quota"):
		return KindQuota
	case status >= 500 || strings.Contains(text, "server_error") || strings.Contains(text, "internal_error") || strings.Contains(text, "overloaded") || strings.Contains(text, "unavailable") || strings.Contains(text, "timeout"):
		return KindTransient
	default:
		return KindClient
	}
}

// CooldownUntil returns the cooldown implied by this failure.
func (e *Error) CooldownUntil(now time.Time) time.Time {
	var fallback time.Duration
	switch e.Kind {
	case KindQuota:
		fallback = 10 * time.Minute
	case KindTransient:
		fallback = time.Minute
	case KindAuth:
		fallback = 5 * time.Minute
	case KindAccount:
		fallback = 30 * time.Minute
	default:
		return now
	}
	until := now.Add(fallback)
	serverSupplied := false
	if e.RetryAfter > 0 {
		until = now.Add(e.RetryAfter)
		serverSupplied = true
	}
	if e.ResetAt.After(now) && (!serverSupplied || e.ResetAt.After(until)) {
		until = e.ResetAt
	}
	return until
}
