package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	kind := KindClient
	switch {
	case isAccountLevelHTTP(status, lower, body, header):
		kind = KindAccount
	case status == http.StatusUnauthorized || strings.Contains(lower, "subscription_sharing_invalid_user"):
		kind = KindAuth
	case status == http.StatusTooManyRequests ||
		strings.Contains(lower, "subscription_sharing_usage_limit_exceeded") ||
		strings.Contains(lower, "subscription_sharing_workplace_individual_usage_limit_exceeded"):
		kind = KindQuota
	case status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout || status >= 500 ||
		strings.Contains(lower, "subscription_sharing_usage_unavailable") ||
		strings.Contains(lower, "subscription_sharing_user_unavailable"):
		kind = KindTransient
	}
	err := &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       append([]byte(nil), body...),
		Header:     header.Clone(),
		RetryAfter: parseRetryAfter(header.Get("Retry-After")),
		ResetAt:    findResetAt(body),
	}
	return err
}

func hasAccountErrorCode(lower string) bool {
	return strings.Contains(lower, "subscription_sharing_user_not_eligible") ||
		strings.Contains(lower, "chatpass_v2_scope_not_authorized") ||
		strings.Contains(lower, "chatpass_v2_invalid_authorization_context") ||
		strings.Contains(lower, "unsupported_country_region_territory")
}

// isAccountLevelHTTP detects SIWC account-level failures: explicit account
// error codes, or a direct-admission 403 carrying only a {"detail": ...}
// policy message without a structured error object.
func isAccountLevelHTTP(status int, lower string, body []byte, header http.Header) bool {
	if hasAccountErrorCode(lower) {
		return true
	}
	if status != http.StatusForbidden {
		return false
	}
	// A Cloudflare challenge or HTML error page on a 403 means the account's
	// egress IP is blocked at the edge, not that the request is malformed.
	if header.Get("Cf-Mitigated") == "challenge" || IsHTMLResponse(header, body) {
		return true
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil {
		return false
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
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return time.Until(at)
	}
	return 0
}

func findResetAt(body []byte) time.Time {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return time.Time{}
	}
	return scanResetAt(value)
}

func scanResetAt(value any) time.Time {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(key, "_", ""))
			if normalized == "resetat" {
				if parsed := parseResetValue(child); !parsed.IsZero() {
					return parsed
				}
			}
			if parsed := scanResetAt(child); !parsed.IsZero() {
				return parsed
			}
		}
	case []any:
		for _, child := range typed {
			if parsed := scanResetAt(child); !parsed.IsZero() {
				return parsed
			}
		}
	}
	return time.Time{}
}

func parseResetValue(value any) time.Time {
	switch typed := value.(type) {
	case string:
		if parsed, err := time.Parse(time.RFC3339Nano, typed); err == nil {
			return parsed
		}
		if seconds, err := strconv.ParseFloat(strings.TrimSpace(typed), 64); err == nil && seconds > 0 {
			if seconds > 1e12 {
				seconds /= 1000
			}
			return time.Unix(int64(seconds), 0)
		}
	case float64:
		if typed > 1e12 {
			typed /= 1000
		}
		whole := int64(typed)
		return time.Unix(whole, 0)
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
	errorObject := extractInBandErrorObject(eventType, root)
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
	status := intFromAny(errorObject["status"])
	if status == 0 {
		status = intFromAny(errorObject["status_code"])
	}
	if status < 400 || status > 599 {
		status = 0
	}
	kind := classifyInBand(status, classification)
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
	return &Error{
		Kind:       kind,
		StatusCode: status,
		Body:       body,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		ResetAt:    scanResetAt(root),
	}
}

func extractInBandErrorObject(eventType string, root map[string]any) map[string]any {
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
	return root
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

func classifyInBand(status int, text string) ErrorKind {
	switch {
	case hasAccountErrorCode(text):
		return KindAccount
	case status == http.StatusUnauthorized || strings.Contains(text, "subscription_sharing_invalid_user") || strings.Contains(text, "authentication") || strings.Contains(text, "invalid_api_key") || strings.Contains(text, "unauthorized"):
		return KindAuth
	case status == http.StatusTooManyRequests || strings.Contains(text, "rate_limit") || strings.Contains(text, "usage_limit") || strings.Contains(text, "quota") || strings.Contains(text, "subscription_sharing_usage_limit"):
		return KindQuota
	case strings.HasPrefix(text, "invalid_request_error ") && status < 500:
		return KindClient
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
