package quota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"pi-codex/internal/egress"
)

// HTTPError is returned when the ChatGPT usage endpoint responds with a non-2xx
// HTTP status code, allowing callers to distinguish 401 token expiry from other
// failures.
type HTTPError struct {
	StatusCode int
	Detail     string
}

func (e *HTTPError) Error() string {
	message := fmt.Sprintf("quota: usage endpoint HTTP %d", e.StatusCode)
	if e.Detail != "" {
		message += " (" + e.Detail + ")"
	}
	return message
}

// IsUnauthorized reports whether err is a 401 response from the usage endpoint.
func IsUnauthorized(err error) bool {
	var httpErr *HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnauthorized
}

// DefaultSessionURL is the ChatGPT web session endpoint used to renew the
// short-lived web access token with the login cookie.
const DefaultSessionURL = "https://chatgpt.com/api/auth/session"

// ErrSessionExpired means the ChatGPT login cookie no longer yields an access
// token and the user must copy a fresh one from the browser.
var ErrSessionExpired = errors.New("quota: ChatGPT login cookie expired or invalid; copy a fresh __Secure-next-auth.session-token")

// Client queries the ChatGPT web usage endpoint.
type Client struct {
	UsageURL   string
	SessionURL string
	Now        func() time.Time
	// ClientForProxy is injectable for tests. nil uses the pure-stdlib egress client.
	ClientForProxy func(proxy string) (*http.Client, error)
}

// NewClient constructs a quota client.
func NewClient(usageURL string) *Client {
	return &Client{UsageURL: usageURL, SessionURL: DefaultSessionURL, Now: time.Now}
}

func (c *Client) httpClient(proxy string) (*http.Client, error) {
	if c.ClientForProxy != nil {
		return c.ClientForProxy(proxy)
	}
	return egress.Client(proxy, 20*time.Second)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func applyResetAfterFallback(window *RateWindow, fetchedAt time.Time) {
	if window != nil && window.ResetAt.IsZero() && window.ResetAfterSeconds > 0 {
		window.ResetAt = fetchedAt.Add(time.Duration(window.ResetAfterSeconds) * time.Second)
	}
}

type liveRateLimit struct {
	Allowed         bool        `json:"allowed"`
	LimitReached    bool        `json:"limit_reached"`
	PrimaryWindow   *RateWindow `json:"primary_window"`
	SecondaryWindow *RateWindow `json:"secondary_window"`
}

type liveUsageResponse struct {
	PlanType             string                `json:"plan_type"`
	Email                string                `json:"email"`
	AccountID            string                `json:"account_id"`
	RateLimit            *liveRateLimit        `json:"rate_limit"`
	AdditionalRateLimits []AdditionalRateLimit `json:"additional_rate_limits"`
	Credits              Credits               `json:"credits"`
}

func decodeLiveUsage(body []byte) (Snapshot, map[string]any, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return Snapshot{}, nil, fmt.Errorf("quota: usage endpoint returned invalid JSON")
	}
	rateRaw, present := raw["rate_limit"]
	if !present || rateRaw == nil {
		return Snapshot{}, nil, fmt.Errorf("quota: usage response is missing rate_limit")
	}
	rateObject, ok := rateRaw.(map[string]any)
	if !ok {
		return Snapshot{}, nil, fmt.Errorf("quota: usage response rate_limit must be a non-null object")
	}
	for _, field := range []string{"allowed", "limit_reached"} {
		value, present := rateObject[field]
		if !present {
			return Snapshot{}, nil, fmt.Errorf("quota: usage response rate_limit is missing %s", field)
		}
		if _, ok := value.(bool); !ok {
			return Snapshot{}, nil, fmt.Errorf("quota: usage response rate_limit %s must be boolean", field)
		}
	}
	var wire liveUsageResponse
	if err := json.Unmarshal(body, &wire); err != nil {
		return Snapshot{}, nil, fmt.Errorf("quota: usage endpoint returned invalid usage JSON: %w", err)
	}
	if wire.RateLimit == nil {
		return Snapshot{}, nil, fmt.Errorf("quota: usage response rate_limit must be a non-null object")
	}
	if err := validateLiveWindows(wire.RateLimit.PrimaryWindow, wire.RateLimit.SecondaryWindow); err != nil {
		return Snapshot{}, nil, err
	}
	for _, extra := range wire.AdditionalRateLimits {
		if err := validateLiveWindows(extra.PrimaryWindow, extra.SecondaryWindow); err != nil {
			return Snapshot{}, nil, err
		}
	}
	if wire.Credits.Balance < 0 || wire.Credits.Balance > 1e12 {
		return Snapshot{}, nil, fmt.Errorf("quota: credit balance is outside sane range")
	}
	snapshot := Snapshot{
		PlanType: wire.PlanType, Email: wire.Email, AccountID: wire.AccountID,
		Allowed: wire.RateLimit.Allowed, LimitReached: wire.RateLimit.LimitReached,
		PrimaryWindow: wire.RateLimit.PrimaryWindow, SecondaryWindow: wire.RateLimit.SecondaryWindow,
		AdditionalRateLimits: wire.AdditionalRateLimits, Credits: wire.Credits,
	}
	return snapshot, raw, nil
}

func validateLiveWindows(windows ...*RateWindow) error {
	for _, window := range windows {
		if window == nil {
			continue
		}
		if window.UsedPercent < 0 || window.UsedPercent > 100 {
			return fmt.Errorf("quota: usage percent is outside sane range")
		}
		if window.LimitWindowSeconds < 0 || window.ResetAfterSeconds < 0 || window.LimitWindowSeconds > 366*24*3600 || window.ResetAfterSeconds > 366*24*3600 {
			return fmt.Errorf("quota: usage window durations are outside sane range")
		}
	}
	return nil
}

// httpErrorDetail classifies a non-2xx usage response into an actionable hint.
// The response body is never included: Cloudflare challenge pages are large
// HTML documents with no diagnostic value.
func httpErrorDetail(response *http.Response) string {
	return classifyHTTPErrorDetail(response, "web access token expired or revoked; copy a fresh JSON from chatgpt.com/api/auth/session")
}

func classifyHTTPErrorDetail(response *http.Response, unauthorizedDetail string) string {
	if response.Header.Get("Cf-Mitigated") == "challenge" {
		return "blocked by Cloudflare challenge; the egress IP or client fingerprint was flagged"
	}
	if response.StatusCode == http.StatusUnauthorized {
		return unauthorizedDetail
	}
	if strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		return "chatgpt.com edge returned an HTML page instead of the usage API"
	}
	return ""
}

// Fetch queries wham/usage with browser-compatible but non-cookie headers.
func (c *Client) Fetch(ctx context.Context, token WebToken, proxy string) (Snapshot, error) {
	if token.AccessToken == "" {
		return Snapshot{}, fmt.Errorf("quota: access token is empty")
	}
	if c.UsageURL == "" {
		return Snapshot{}, fmt.Errorf("quota: usage URL is empty")
	}
	if err := egress.ValidateEndpointURL(c.UsageURL, "ChatGPT usage"); err != nil {
		return Snapshot{}, err
	}
	client, err := c.httpClient(proxy)
	if err != nil {
		return Snapshot{}, err
	}
	// egress.Client builds a fresh Transport per call, so idle connections
	// would otherwise linger for 90s per fetch.
	defer client.CloseIdleConnections()
	client = egress.ClientWithRedirectRejection(client)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.UsageURL, nil)
	if err != nil {
		return Snapshot{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	if token.AccountID != "" {
		request.Header.Set("ChatGPT-Account-Id", token.AccountID)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Referer", "https://chatgpt.com/settings/usage")
	request.Header.Set("Origin", "https://chatgpt.com")
	request.Header.Set("User-Agent", browserUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return Snapshot{}, fmt.Errorf("quota: usage request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return Snapshot{}, fmt.Errorf("quota: read usage response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Snapshot{}, &HTTPError{StatusCode: response.StatusCode, Detail: httpErrorDetail(response)}
	}
	snapshot, raw, err := decodeLiveUsage(body)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Raw = raw
	if snapshot.AccountID == "" {
		snapshot.AccountID = token.AccountID
	}
	if snapshot.Email == "" {
		snapshot.Email = token.Email
	}
	snapshot.FetchedAt = c.now()
	applyResetAfterFallback(snapshot.PrimaryWindow, snapshot.FetchedAt)
	applyResetAfterFallback(snapshot.SecondaryWindow, snapshot.FetchedAt)
	for i := range snapshot.AdditionalRateLimits {
		applyResetAfterFallback(snapshot.AdditionalRateLimits[i].PrimaryWindow, snapshot.FetchedAt)
		applyResetAfterFallback(snapshot.AdditionalRateLimits[i].SecondaryWindow, snapshot.FetchedAt)
	}
	snapshot.RemainingPercent = snapshot.ComputeRemainingPercent()
	return snapshot, nil
}

// RenewWebToken exchanges the __Secure-next-auth.session-token login cookie
// for a fresh web access token at the session endpoint. The returned
// SessionToken is the rotated cookie when the server rotates it (JSON
// sessionToken or chunked/single Set-Cookie), otherwise the input cookie.
func (c *Client) RenewWebToken(ctx context.Context, sessionToken, proxy string) (WebToken, error) {
	if strings.TrimSpace(sessionToken) == "" {
		return WebToken{}, fmt.Errorf("quota: session token cookie is empty")
	}
	if c.SessionURL == "" {
		return WebToken{}, fmt.Errorf("quota: session URL is empty")
	}
	if err := egress.ValidateEndpointURL(c.SessionURL, "ChatGPT session"); err != nil {
		return WebToken{}, err
	}
	client, err := c.httpClient(proxy)
	if err != nil {
		return WebToken{}, err
	}
	defer client.CloseIdleConnections()
	client = egress.ClientWithRedirectRejection(client)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.SessionURL, nil)
	if err != nil {
		return WebToken{}, err
	}
	request.Header.Set("Cookie", "__Secure-next-auth.session-token="+sessionToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Referer", "https://chatgpt.com/")
	request.Header.Set("User-Agent", browserUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return WebToken{}, fmt.Errorf("quota: session request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return WebToken{}, fmt.Errorf("quota: read session response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return WebToken{}, &HTTPError{
			StatusCode: response.StatusCode,
			Detail:     classifyHTTPErrorDetail(response, "ChatGPT login cookie expired or invalid; copy a fresh __Secure-next-auth.session-token"),
		}
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err == nil {
		if message, _ := raw["error"].(string); message != "" {
			return WebToken{}, ErrSessionExpired
		}
	}
	token, err := ParseWebTokenInput(string(body))
	if err != nil || token.AccessToken == "" {
		return WebToken{}, ErrSessionExpired
	}
	token.SessionToken = rotatedSessionToken(token.SessionToken, response, sessionToken)
	return token, nil
}

// rotatedSessionToken picks the freshest login cookie: JSON sessionToken,
// then Set-Cookie (single or NextAuth chunks, ignoring deletion cookies),
// then the cookie that was sent.
func rotatedSessionToken(jsonToken string, response *http.Response, sent string) string {
	if jsonToken != "" {
		return jsonToken
	}
	chunks := map[int]string{}
	chunked := false
	single := ""
	for _, cookie := range response.Cookies() {
		if cookie.Value == "" || cookie.MaxAge < 0 {
			continue
		}
		if cookie.Name == "__Secure-next-auth.session-token" {
			single = cookie.Value
			continue
		}
		if suffix, ok := strings.CutPrefix(cookie.Name, "__Secure-next-auth.session-token."); ok {
			if index, err := strconv.Atoi(suffix); err == nil {
				chunked = true
				chunks[index] = cookie.Value
			}
		}
	}
	if chunked {
		ordered := make([]int, 0, len(chunks))
		for index := range chunks {
			ordered = append(ordered, index)
		}
		sort.Ints(ordered)
		var joined strings.Builder
		for _, index := range ordered {
			joined.WriteString(chunks[index])
		}
		return joined.String()
	}
	if single != "" {
		return single
	}
	return sent
}
