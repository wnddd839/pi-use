// Package quota parses ChatGPT web session tokens and queries the ChatGPT
// usage endpoint that backs https://chatgpt.com/settings/usage.
package quota

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// WebToken is the parsed result of either a raw accessToken JWT or the full
// JSON object copied from https://chatgpt.com/api/auth/session.
type WebToken struct {
	AccessToken string
	AccountID   string
	UserID      string
	Email       string
}

// ParseWebTokenInput accepts a raw JWT access token or the complete
// /api/auth/session JSON object.
func ParseWebTokenInput(input string) (WebToken, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return WebToken{}, errors.New("quota: web token input is empty")
	}
	if !strings.HasPrefix(input, "{") {
		if len(strings.Split(input, ".")) != 3 {
			return WebToken{}, errors.New("quota: raw web token is not a JWT")
		}
		return WebToken{AccessToken: input}, nil
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(input), &raw); err != nil {
		return WebToken{}, fmt.Errorf("quota: session JSON is invalid: %w", err)
	}
	token := stringValue(raw, "accessToken", "access_token", "token")
	if token == "" {
		return WebToken{}, errors.New("quota: session JSON does not contain accessToken")
	}
	result := WebToken{AccessToken: token}
	if account, ok := raw["account"].(map[string]any); ok {
		result.AccountID = stringValue(account, "id", "account_id", "accountId")
	}
	if user, ok := raw["user"].(map[string]any); ok {
		result.UserID = stringValue(user, "id", "user_id", "userId")
		result.Email = stringValue(user, "email")
	}
	if result.AccountID == "" {
		result.AccountID = stringValue(raw, "accountId", "account_id")
	}
	return result, nil
}

func stringValue(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// RateWindow is one ChatGPT usage accounting window.
type RateWindow struct {
	UsedPercent        float64   `json:"used_percent"`
	LimitWindowSeconds int64     `json:"limit_window_seconds"`
	ResetAfterSeconds  int64     `json:"reset_after_seconds"`
	ResetAt            time.Time `json:"reset_at"`
}

// UnmarshalJSON accepts ISO timestamps and Unix seconds/milliseconds for reset_at.
func (w *RateWindow) UnmarshalJSON(data []byte) error {
	type wireWindow struct {
		UsedPercent        float64         `json:"used_percent"`
		LimitWindowSeconds int64           `json:"limit_window_seconds"`
		ResetAfterSeconds  int64           `json:"reset_after_seconds"`
		ResetAt            json.RawMessage `json:"reset_at"`
	}
	var wire wireWindow
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	w.UsedPercent = wire.UsedPercent
	w.LimitWindowSeconds = wire.LimitWindowSeconds
	w.ResetAfterSeconds = wire.ResetAfterSeconds
	if len(wire.ResetAt) > 0 && string(wire.ResetAt) != "null" {
		reset, err := parseFlexibleTime(wire.ResetAt)
		if err != nil {
			return err
		}
		w.ResetAt = reset
	}
	return nil
}

func parseFlexibleTime(raw json.RawMessage) (time.Time, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if text == "" {
			return time.Time{}, nil
		}
		if parsed, err := time.Parse(time.RFC3339Nano, text); err == nil {
			return parsed, nil
		}
		return time.Time{}, fmt.Errorf("quota: invalid reset_at timestamp %q", text)
	}
	var seconds float64
	if err := json.Unmarshal(raw, &seconds); err != nil {
		return time.Time{}, fmt.Errorf("quota: invalid reset_at value")
	}
	if seconds > 1e12 {
		seconds /= 1000
	}
	whole := int64(seconds)
	nanos := int64((seconds - float64(whole)) * float64(time.Second))
	return time.Unix(whole, nanos), nil
}

// AdditionalRateLimit preserves the useful shape of extra limiter entries.
type AdditionalRateLimit struct {
	Name            string      `json:"name,omitempty"`
	Allowed         bool        `json:"allowed"`
	LimitReached    bool        `json:"limit_reached"`
	PrimaryWindow   *RateWindow `json:"primary_window,omitempty"`
	SecondaryWindow *RateWindow `json:"secondary_window,omitempty"`
}

// Credits is the ChatGPT credit state.
type Credits struct {
	HasCredits          bool    `json:"has_credits"`
	Unlimited           bool    `json:"unlimited"`
	OverageLimitReached bool    `json:"overage_limit_reached"`
	Balance             float64 `json:"balance"`
}

// Snapshot is the normalized usage response.
type Snapshot struct {
	PlanType             string                `json:"plan_type,omitempty"`
	Email                string                `json:"email,omitempty"`
	AccountID            string                `json:"account_id,omitempty"`
	Allowed              bool                  `json:"allowed"`
	LimitReached         bool                  `json:"limit_reached"`
	PrimaryWindow        *RateWindow           `json:"primary_window,omitempty"`
	SecondaryWindow      *RateWindow           `json:"secondary_window,omitempty"`
	AdditionalRateLimits []AdditionalRateLimit `json:"additional_rate_limits,omitempty"`
	Credits              Credits               `json:"credits"`
	RemainingPercent     float64               `json:"remaining_percent"`
	FetchedAt            time.Time             `json:"fetched_at"`
	Raw                  map[string]any        `json:"-"`
}

// UnmarshalJSON accepts the production shape where limiter state is nested
// under rate_limit, while also accepting the normalized flat shape used in
// pi-codex state files and tests.
func (s *Snapshot) UnmarshalJSON(data []byte) error {
	type limiter struct {
		Allowed         bool        `json:"allowed"`
		LimitReached    bool        `json:"limit_reached"`
		PrimaryWindow   *RateWindow `json:"primary_window"`
		SecondaryWindow *RateWindow `json:"secondary_window"`
	}
	var wire struct {
		PlanType             string                `json:"plan_type"`
		Email                string                `json:"email"`
		AccountID            string                `json:"account_id"`
		Allowed              bool                  `json:"allowed"`
		LimitReached         bool                  `json:"limit_reached"`
		PrimaryWindow        *RateWindow           `json:"primary_window"`
		SecondaryWindow      *RateWindow           `json:"secondary_window"`
		RateLimit            *limiter              `json:"rate_limit"`
		AdditionalRateLimits []AdditionalRateLimit `json:"additional_rate_limits"`
		Credits              Credits               `json:"credits"`
		RemainingPercent     float64               `json:"remaining_percent"`
		FetchedAt            time.Time             `json:"fetched_at"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	s.PlanType = wire.PlanType
	s.Email = wire.Email
	s.AccountID = wire.AccountID
	s.Allowed = wire.Allowed
	s.LimitReached = wire.LimitReached
	s.PrimaryWindow = wire.PrimaryWindow
	s.SecondaryWindow = wire.SecondaryWindow
	s.AdditionalRateLimits = wire.AdditionalRateLimits
	s.Credits = wire.Credits
	s.RemainingPercent = wire.RemainingPercent
	s.FetchedAt = wire.FetchedAt
	if wire.RateLimit != nil {
		s.Allowed = wire.RateLimit.Allowed
		s.LimitReached = wire.RateLimit.LimitReached
		s.PrimaryWindow = wire.RateLimit.PrimaryWindow
		s.SecondaryWindow = wire.RateLimit.SecondaryWindow
	}
	return nil
}

// MarshalJSON keeps remaining_percent synchronized with the normalized fields.
func (s Snapshot) MarshalJSON() ([]byte, error) {
	type alias Snapshot
	s.RemainingPercent = s.ComputeRemainingPercent()
	return json.Marshal(alias(s))
}

// ComputeRemainingPercent implements the specified 0..100 remaining rule.
func (s Snapshot) ComputeRemainingPercent() float64 {
	if !s.Allowed || s.LimitReached {
		return 0
	}
	maxUsed := 0.0
	if s.PrimaryWindow != nil {
		maxUsed = max(maxUsed, s.PrimaryWindow.UsedPercent)
	}
	if s.SecondaryWindow != nil {
		maxUsed = max(maxUsed, s.SecondaryWindow.UsedPercent)
	}
	remaining := 100 - maxUsed
	if remaining < 0 {
		return 0
	}
	if remaining > 100 {
		return 100
	}
	return remaining
}

// EarliestActiveReset returns the earliest future reset in the primary or
// secondary windows, or false if none exists.
func (s Snapshot) EarliestActiveReset(now time.Time) (time.Time, bool) {
	var best time.Time
	consider := func(window *RateWindow) {
		if window == nil || window.ResetAt.IsZero() || !window.ResetAt.After(now) {
			return
		}
		if best.IsZero() || window.ResetAt.Before(best) {
			best = window.ResetAt
		}
	}
	consider(s.PrimaryWindow)
	consider(s.SecondaryWindow)
	for _, extra := range s.AdditionalRateLimits {
		consider(extra.PrimaryWindow)
		consider(extra.SecondaryWindow)
	}
	return best, !best.IsZero()
}
