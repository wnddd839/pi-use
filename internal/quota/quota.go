// Package quota parses ChatGPT web session tokens and queries the ChatGPT
// usage endpoint that backs https://chatgpt.com/settings/usage.
package quota

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// WebToken is the parsed result of a raw accessToken JWT, a Bearer header /
// DevTools cURL snippet from chatgpt.com/settings/usage, or the full JSON
// object copied from https://chatgpt.com/api/auth/session.
type WebToken struct {
	AccessToken string
	AccountID   string
	UserID      string
	Email       string
	// SessionToken is the __Secure-next-auth.session-token login cookie. It
	// outlives the 10-day access token and can renew it via /api/auth/session.
	SessionToken string
}

// TokenExpiry decodes the unverified exp claim from a JWT access token for UI
// display purposes only. Returns zero time if absent or not a JWT.
func TokenExpiry(token string) time.Time {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return time.Time{}
		}
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return time.Time{}
	}
	if exp, ok := claims["exp"].(float64); ok && exp > 0 {
		return time.Unix(int64(exp), 0)
	}
	return time.Time{}
}

func accountIDFromJWT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	for _, key := range []string{"chatgpt_account_id", "account_id", "accountId"} {
		if value, ok := claims[key].(string); ok && validAccountID(value) {
			return value
		}
	}
	for _, nested := range claims {
		object, ok := nested.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"chatgpt_account_id", "account_id", "accountId"} {
			if value, ok := object[key].(string); ok && validAccountID(value) {
				return value
			}
		}
	}
	return ""
}

func validAccountID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

var (
	bearerJWTExtractPattern  = regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`)
	accountIDHeaderExtractRe = regexp.MustCompile(`(?i)chatgpt-account-id["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{1,128})`)
	sessionTokenExtractRe    = regexp.MustCompile(`__Secure-next-auth\.session-token(?:\.(\d+))?=([A-Za-z0-9._~-]+)`)
)

// extractSessionToken pulls the NextAuth session cookie out of a cookie
// header, a bash or Windows-cmd cURL snippet, or a fetch copy. NextAuth
// chunks long values into .0/.1/... cookies; chunks are concatenated in
// index order.
func extractSessionToken(input string) (string, error) {
	matches := sessionTokenExtractRe.FindAllStringSubmatch(input, -1)
	if len(matches) == 0 {
		return "", nil
	}
	chunks := map[int]string{}
	single := ""
	for _, m := range matches {
		if m[1] == "" {
			single = m[2]
			continue
		}
		index, err := strconv.Atoi(m[1])
		if err != nil {
			return "", errors.New("quota: invalid session cookie chunk index")
		}
		chunks[index] = m[2]
	}
	if len(chunks) == 0 {
		return single, nil
	}
	joined := joinSessionChunks(chunks)
	if joined == "" {
		return "", errors.New("登录 Cookie 分片不完整，请复制完整 Cookie 请求头")
	}
	return joined, nil
}

func joinSessionChunks(chunks map[int]string) string {
	var joined strings.Builder
	for index := range len(chunks) {
		if chunks[index] == "" {
			return ""
		}
		joined.WriteString(chunks[index])
	}
	return joined.String()
}

// ParseWebTokenInput accepts:
//  1. Complete JSON copied from https://chatgpt.com/api/auth/session
//  2. A raw JWT accessToken (with or without a "Bearer " prefix)
//  3. A DevTools Copy-as-cURL / Copy-as-fetch / raw header snippet captured
//     from https://chatgpt.com/settings/usage?tab=overview
func ParseWebTokenInput(input string) (WebToken, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return WebToken{}, errors.New("quota: web token input is empty")
	}
	if !strings.HasPrefix(input, "{") {
		cookie, err := extractSessionToken(input)
		if err != nil {
			return WebToken{}, err
		}
		result := WebToken{SessionToken: cookie}
		if m := bearerJWTExtractPattern.FindStringSubmatch(input); len(m) == 2 {
			result.AccessToken = strings.TrimSpace(m[1])
			result.AccountID = accountIDFromJWT(result.AccessToken)
			if am := accountIDHeaderExtractRe.FindStringSubmatch(input); len(am) == 2 && validAccountID(am[1]) {
				result.AccountID = am[1]
			}
		} else if result.SessionToken == "" && len(strings.Split(input, ".")) == 3 && !strings.ContainsAny(input, " \t\r\n") {
			result.AccessToken = input
			result.AccountID = accountIDFromJWT(input)
		}
		if result.SessionToken == "" && result.AccessToken == "" &&
			len(strings.Split(input, ".")) == 5 && !strings.ContainsAny(input, " \t\r\n") {
			// A bare NextAuth JWE (5 dot-separated segments, some possibly
			// empty) is the session cookie value pasted on its own.
			result.SessionToken = input
		}
		if result.AccessToken == "" && result.SessionToken == "" {
			return WebToken{}, errors.New("quota: raw web token is not a JWT")
		}
		return result, nil
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(input), &raw); err != nil {
		return WebToken{}, fmt.Errorf("quota: session JSON is invalid: %w", err)
	}
	token := stringValue(raw, "accessToken", "access_token", "token")
	result := WebToken{AccessToken: token, AccountID: accountIDFromJWT(token)}
	result.SessionToken = stringValue(raw, "sessionToken", "session_token")
	if result.AccessToken == "" && result.SessionToken == "" {
		return WebToken{}, errors.New("quota: session JSON does not contain accessToken")
	}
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
	UsedPercentMissing bool      `json:"-"`
	LimitWindowSeconds int64     `json:"limit_window_seconds"`
	ResetAfterSeconds  int64     `json:"reset_after_seconds"`
	ResetAt            time.Time `json:"reset_at"`
}

// UnmarshalJSON accepts ISO timestamps and Unix seconds/milliseconds for reset_at.
func (w *RateWindow) UnmarshalJSON(data []byte) error {
	type wireWindow struct {
		UsedPercent        json.RawMessage `json:"used_percent"`
		LimitWindowSeconds json.RawMessage `json:"limit_window_seconds"`
		ResetAfterSeconds  json.RawMessage `json:"reset_after_seconds"`
		ResetAt            json.RawMessage `json:"reset_at"`
	}
	var wire wireWindow
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	var err error
	if w.UsedPercent, err = parseFlexibleNumber(wire.UsedPercent); err != nil {
		return fmt.Errorf("quota: invalid used_percent: %w", err)
	}
	var limitWindow, resetAfter float64
	if limitWindow, err = parseFlexibleNumber(wire.LimitWindowSeconds); err != nil {
		return fmt.Errorf("quota: invalid limit_window_seconds: %w", err)
	}
	if resetAfter, err = parseFlexibleNumber(wire.ResetAfterSeconds); err != nil {
		return fmt.Errorf("quota: invalid reset_after_seconds: %w", err)
	}
	w.LimitWindowSeconds = int64(limitWindow)
	w.ResetAfterSeconds = int64(resetAfter)
	if len(wire.ResetAt) > 0 && string(wire.ResetAt) != "null" {
		reset, err := parseFlexibleTime(wire.ResetAt)
		if err != nil {
			return err
		}
		w.ResetAt = reset
	}
	return nil
}

func parseFlexibleNumber(raw json.RawMessage) (float64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var number float64
	if err := json.Unmarshal(raw, &number); err == nil {
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return 0, errors.New("number is not finite")
		}
		return number, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, errors.New("not a number or numeric string")
	}
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "$")
	text = strings.TrimSpace(strings.ReplaceAll(text, ",", ""))
	if text == "" {
		return 0, nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err == nil && (math.IsNaN(value) || math.IsInf(value, 0)) {
		return 0, errors.New("number is not finite")
	}
	return value, err
}

const maxUnixResetAtSeconds = 253402300799 // 9999-12-31T23:59:59Z

func unixTimeFromFlexibleSeconds(seconds float64) (time.Time, error) {
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return time.Time{}, errors.New("quota: reset_at is not finite")
	}
	if seconds > 1e12 {
		seconds /= 1000
	}
	if seconds < 0 || seconds > maxUnixResetAtSeconds {
		return time.Time{}, errors.New("quota: reset_at is outside sane range")
	}
	whole := int64(seconds)
	nanos := int64((seconds - float64(whole)) * float64(time.Second))
	return time.Unix(whole, nanos), nil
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
		if seconds, err := strconv.ParseFloat(strings.TrimSpace(text), 64); err == nil {
			return unixTimeFromFlexibleSeconds(seconds)
		}
		return time.Time{}, fmt.Errorf("quota: invalid reset_at timestamp %q", text)
	}
	var seconds float64
	if err := json.Unmarshal(raw, &seconds); err != nil {
		return time.Time{}, fmt.Errorf("quota: invalid reset_at value")
	}
	return unixTimeFromFlexibleSeconds(seconds)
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

// UnmarshalJSON accepts both numeric balances and the currency strings emitted
// by some ChatGPT backend responses.
func (c *Credits) UnmarshalJSON(data []byte) error {
	type wireCredits struct {
		HasCredits          bool            `json:"has_credits"`
		Unlimited           bool            `json:"unlimited"`
		OverageLimitReached bool            `json:"overage_limit_reached"`
		Balance             json.RawMessage `json:"balance"`
	}
	var wire wireCredits
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	balance, err := parseFlexibleNumber(wire.Balance)
	if err != nil {
		return fmt.Errorf("quota: invalid credit balance: %w", err)
	}
	c.HasCredits = wire.HasCredits
	c.Unlimited = wire.Unlimited
	c.OverageLimitReached = wire.OverageLimitReached
	c.Balance = balance
	return nil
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

// IsExhausted reports whether any quota gate or main accounting window is
// exhausted.
func (s Snapshot) IsExhausted() bool {
	if !s.Allowed || s.LimitReached {
		return true
	}
	if s.PrimaryWindow != nil && s.PrimaryWindow.UsedPercent >= 100 {
		return true
	}
	return s.SecondaryWindow != nil && s.SecondaryWindow.UsedPercent >= 100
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

// BlockingReset returns the reset instant that must pass before an exhausted
// snapshot can recover. Exhausted windows (used_percent >= 100) take
// precedence using the latest future reset so a full 7d window is never
// shortened by an unexhausted 5h window or an unrelated additional limit.
func (s Snapshot) BlockingReset(now time.Time) (time.Time, bool) {
	var blocking time.Time
	hasFullWindow := false
	considerLatest := func(window *RateWindow) {
		if window == nil || window.UsedPercent < 100 {
			return
		}
		hasFullWindow = true
		if window.ResetAt.After(now) && window.ResetAt.After(blocking) {
			blocking = window.ResetAt
		}
	}
	considerLatest(s.PrimaryWindow)
	considerLatest(s.SecondaryWindow)
	if hasFullWindow {
		return blocking, !blocking.IsZero()
	}
	for _, extra := range s.AdditionalRateLimits {
		considerLatest(extra.PrimaryWindow)
		considerLatest(extra.SecondaryWindow)
	}
	if hasFullWindow {
		return blocking, !blocking.IsZero()
	}
	if s.Allowed && !s.LimitReached {
		return time.Time{}, false
	}
	var earliest time.Time
	considerEarliest := func(window *RateWindow) {
		if window == nil || window.ResetAt.IsZero() || !window.ResetAt.After(now) {
			return
		}
		if earliest.IsZero() || window.ResetAt.Before(earliest) {
			earliest = window.ResetAt
		}
	}
	considerEarliest(s.PrimaryWindow)
	considerEarliest(s.SecondaryWindow)
	if !earliest.IsZero() {
		return earliest, true
	}
	for _, extra := range s.AdditionalRateLimits {
		if !extra.Allowed || extra.LimitReached {
			considerEarliest(extra.PrimaryWindow)
			considerEarliest(extra.SecondaryWindow)
		}
	}
	if !earliest.IsZero() {
		return earliest, true
	}
	return s.EarliestActiveReset(now)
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
