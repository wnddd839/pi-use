// Package upstream implements the official api.openai.com/v1 Responses and
// Models endpoints with SIWC-specific sanitization and error classification.
package upstream

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/egress"
)

const UserAgent = "pi-codex/0.1.0"

const modelsRequestTimeout = 15 * time.Second
const maxErrorBodyTimeout = 15 * time.Second

// ValidateAffinityID bounds session affinity identifiers before they are used
// in map keys or outbound HTTP headers. Printable ASCII keeps CR/LF/header
// injection and control characters out while remaining compatible with UUIDs.
func ValidateAffinityID(value string) bool {
	if len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// Client is safe for concurrent use. Transports are cached per exact proxy URL
// so pooling works without ever leaking one account's egress into another.
type Client struct {
	BaseURL string

	mu         sync.Mutex
	transports map[string]*http.Transport
}

// NewClient constructs an upstream client. baseURL normally ends in /v1.
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		transports: make(map[string]*http.Transport),
	}
}

// Request is one upstream call using one account credential and egress.
type Request struct {
	AccessToken      string
	Proxy            string
	SessionID        string
	ClientRequestID  string
	Payload          []byte
	ErrorBodyTimeout time.Duration
}

func (c *Client) transportFor(proxyURL string) (*http.Transport, error) {
	proxy, err := egress.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	key := proxyURL
	c.mu.Lock()
	defer c.mu.Unlock()
	if transport, ok := c.transports[key]; ok {
		return transport, nil
	}
	transport, err := proxy.Transport(egress.BaseTransport())
	if err != nil {
		return nil, err
	}
	transport.ResponseHeaderTimeout = 120 * time.Second
	c.transports[key] = transport
	return transport, nil
}

// CloseIdleConnections releases keep-alive resources for every cached egress.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, transport := range c.transports {
		transport.CloseIdleConnections()
	}
}

// Responses opens a streaming POST /responses request. For non-2xx statuses
// the body is consumed, truncated by the caller's read limit, closed, and
// classified before this function returns.
func (c *Client) Responses(ctx context.Context, input Request) (*http.Response, error) {
	if err := egress.ValidateEndpointURL(c.BaseURL, "upstream base"); err != nil {
		return nil, err
	}
	if input.AccessToken == "" {
		return nil, fmt.Errorf("upstream: access token is empty")
	}
	payload, err := SanitizeResponsesPayload(input.Payload)
	if err != nil {
		return nil, fmt.Errorf("upstream: sanitize Responses payload: %w", err)
	}
	transport, err := c.transportFor(input.Proxy)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/responses", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+input.AccessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "text/event-stream")
	request.Header.Set("User-Agent", UserAgent)
	if input.SessionID != "" {
		if !ValidateAffinityID(input.SessionID) {
			return nil, fmt.Errorf("upstream: session id is invalid")
		}
		request.Header.Set("session-id", input.SessionID)
	}
	if input.ClientRequestID != "" {
		if !ValidateAffinityID(input.ClientRequestID) {
			return nil, fmt.Errorf("upstream: client request id is invalid")
		}
		request.Header.Set("x-client-request-id", input.ClientRequestID)
	} else if input.SessionID != "" {
		request.Header.Set("x-client-request-id", input.SessionID)
	}
	response, err := (&http.Client{Transport: transport, CheckRedirect: egress.RejectRedirect}).Do(request)
	if err != nil {
		return nil, TransportErrorFor(err, input.Proxy != "")
	}
	failed := response.StatusCode < 200 || response.StatusCode >= 300
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	html := strings.Contains(contentType, "text/html")
	if !failed && !html && !strings.Contains(contentType, "application/json") {
		return response, nil
	}
	body, readErr := readErrorBody(response.Body, input.ErrorBodyTimeout)
	if readErr != nil {
		if ctx.Err() != nil {
			return nil, TransportError(ctx.Err())
		}
		if response.StatusCode == http.StatusTooManyRequests {
			return nil, ClassifyHTTP(response.StatusCode, nil, response.Header)
		}
		return nil, TransportErrorFor(readErr, input.Proxy != "")
	}
	if failed {
		return nil, ClassifyHTTP(response.StatusCode, body, response.Header)
	}
	if html || IsHTMLResponse(response.Header, body) {
		return nil, ClassifyHTTP(http.StatusForbidden, body, response.Header)
	}
	return nil, inBandError("error", body, response.Header)
}

func readErrorBody(body io.ReadCloser, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 || timeout > maxErrorBodyTimeout {
		timeout = maxErrorBodyTimeout
	}
	timer := time.AfterFunc(timeout, func() { _ = body.Close() })
	data, err := io.ReadAll(io.LimitReader(body, 4<<20))
	if !timer.Stop() {
		return nil, context.DeadlineExceeded
	}
	_ = body.Close()
	return data, err
}

// Models performs GET /models and returns the verbatim response body.
func (c *Client) Models(ctx context.Context, input Request) ([]byte, error) {
	if err := egress.ValidateEndpointURL(c.BaseURL, "upstream base"); err != nil {
		return nil, err
	}
	if input.AccessToken == "" {
		return nil, fmt.Errorf("upstream: access token is empty")
	}
	transport, err := c.transportFor(input.Proxy)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+input.AccessToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", UserAgent)
	modelCtx, cancel := context.WithTimeout(ctx, modelsRequestTimeout)
	defer cancel()
	request = request.WithContext(modelCtx)
	response, err := (&http.Client{Transport: transport, CheckRedirect: egress.RejectRedirect}).Do(request)
	if err != nil {
		return nil, TransportError(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, TransportError(err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, ClassifyHTTP(response.StatusCode, body, response.Header)
	}
	return body, nil
}
