package upstream

import (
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
	case status == http.StatusUnauthorized:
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
