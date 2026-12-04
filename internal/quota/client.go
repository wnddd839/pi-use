package quota

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"pi-codex/internal/egress"
)

// Client queries the ChatGPT web usage endpoint.
type Client struct {
	UsageURL string
	Now      func() time.Time
	// ClientForProxy is injectable for tests. nil uses the pure-stdlib egress client.
	ClientForProxy func(proxy string) (*http.Client, error)
}

// NewClient constructs a quota client.
func NewClient(usageURL string) *Client {
	return &Client{UsageURL: usageURL, Now: time.Now}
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

// Fetch queries wham/usage with browser-compatible but non-cookie headers.
func (c *Client) Fetch(ctx context.Context, token WebToken, proxy string) (Snapshot, error) {
	if token.AccessToken == "" {
		return Snapshot{}, fmt.Errorf("quota: access token is empty")
	}
	if c.UsageURL == "" {
		return Snapshot{}, fmt.Errorf("quota: usage URL is empty")
	}
	client, err := c.httpClient(proxy)
	if err != nil {
		return Snapshot{}, err
	}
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
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return Snapshot{}, fmt.Errorf("quota: read usage response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Snapshot{}, fmt.Errorf("quota: usage endpoint HTTP %d", response.StatusCode)
	}
	var snapshot Snapshot
	if err := json.Unmarshal(body, &snapshot); err != nil {
		return Snapshot{}, fmt.Errorf("quota: usage endpoint returned invalid JSON: %w", err)
	}
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)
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
