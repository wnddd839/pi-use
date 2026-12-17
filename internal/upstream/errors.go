package upstream

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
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
		return "upstream transport error"
	}
	if e.StatusCode != 0 {
		return fmt.Sprintf("upstream HTTP %d (%s)", e.StatusCode, e.Kind)
	}
	return fmt.Sprintf("upstream %s error", e.Kind)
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
		strings.Contains(lower, "subscription_sharing_usage_unavailable") ||
		strings.Contains(lower, "subscription_sharing_user_unavailable"):
		kind = KindTransient
	}
	reset, delay := cooldownHints(payload, time.Now())
	return &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       append([]byte(nil), body...),
		Header:     header.Clone(),
		RetryAfter: max(delay, parseRetryAfter(header.Get("Retry-After"))),
		ResetAt:    reset,
	}
}

func hasAccountErrorCode(lower string, object map[string]any) bool {
	for _, key := range []string{"code", "type"} {
		switch strings.ToLower(firstString(object, key)) {
		case "account_deactivated", "account_disabled", "account_suspended", "account_banned", "organization_deactivated", "permission_denied", "permission_denied_error", "insufficient_permissions":
			return true
		}
	}
	return strings.Contains(lower, "subscription_sharing_user_not_eligible") ||
		strings.Contains(lower, "chatpass_v2_scope_not_authorized") ||
		strings.Contains(lower, "chatpass_v2_invalid_authorization_context") ||
		strings.Contains(lower, "unsupported_country_region_territory")
}

func hasSubscriptionLimitCode(text string) bool {
	return strings.Contains(text, "subscription_sharing_usage_limit_exceeded") ||
		strings.Contains(text, "subscription_sharing_workplace_individual_usage_limit_exceeded")
}

func hasQuotaError(object map[string]any) bool {
	for _, key := range []string{"code", "type", "error"} {
		switch strings.ToLower(firstString(object, key)) {
		case "usage_limit_reached", "usage_limit_exceeded", "rate_limit_exceeded", "insufficient_quota", "quota_exceeded":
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

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if delay := positiveDelay(value); delay > 0 {
		return delay
	}
	if at, err := http.ParseTime(value); err == nil {
		return time.Until(at)
	}
	return 0
}

func cooldownHints(payload any, now time.Time) (time.Time, time.Duration) {
	var reset time.Time
	var relative, retry time.Duration
	var scan func(any)
	scan = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				switch strings.ToLower(strings.ReplaceAll(key, "_", "")) {
				case "resetat", "resetsat":
					if at := parseResetValue(child); at.After(now) && (reset.IsZero() || at.Before(reset)) {
						reset = at
					}
				case "resetsinseconds", "resetafterseconds":
					if delay := positiveDelay(child); delay > 0 && (relative == 0 || delay < relative) {
						relative = delay
					}
				case "retryafter":
					retry = max(retry, positiveDelay(child))
				default:
					scan(child)
				}
			}
		case []any:
			for _, child := range typed {
				scan(child)
			}
		}
	}
	scan(payload)
	if relative > 0 && (reset.IsZero() || relative < reset.Sub(now)) {
		return time.Time{}, max(retry, relative)
	}
	return reset, retry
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
	reset, delay := cooldownHints(root, time.Now())
	return &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       body,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		ResetAt:    reset,
		RetryAfter: delay,
	}
}

func extractErrorObject(eventType string, root map[string]any) map[string]any {
	if eventType == "response.failed" {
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
