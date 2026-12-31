package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pi-codex/internal/egress"
)

// UserAgent aligns token endpoint requests with the official OpenAI JS SDK
// instead of leaking Go's default Go-http-client header.
const UserAgent = "OpenAI/JS 6.16.0"

type tokenEndpointResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// TerminalError marks a refresh-token rejection that no retry can fix; the
// user must sign in again. It is never returned for transient HTTP failures.
type TerminalError struct {
	Status int
	Code   string
}

func (e *TerminalError) Error() string {
	return fmt.Sprintf("oauth: terminal token endpoint error (HTTP %d): %s", e.Status, e.Code)
}

var terminalRefreshErrorCodes = map[string]bool{
	"invalid_grant":             true,
	"invalid_refresh_token":     true,
	"token_expired":             true,
	"refresh_token_expired":     true,
	"refresh_token_invalidated": true,
	"refresh_token_reused":      true,
}

// IsTerminalRefreshError reports whether err is a terminal refresh-token
// rejection carrying one of the known non-recoverable error codes.
func IsTerminalRefreshError(err error) bool {
	var terminal *TerminalError
	return errors.As(err, &terminal)
}

func terminalErrorOrNil(status int, code string) error {
	if terminalRefreshErrorCodes[code] {
		return &TerminalError{Status: status, Code: code}
	}
	return nil
}

// safeOAuthErrorCode accepts standard machine-readable OAuth error codes but
// deliberately drops free-form error_description text, which may reflect user
// input or token material back to the caller.
func safeOAuthErrorCode(code string) string {
	if len(code) == 0 || len(code) > 80 {
		return ""
	}
	for _, r := range code {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return ""
	}
	return code
}

// Exchange performs the authorization-code PKCE exchange.
func (c *HTTPTokenClient) Exchange(ctx context.Context, req ExchangeRequest) (TokenSet, error) {
	if req.ClientID == "" || req.Code == "" || req.Verifier == "" || req.RedirectURI == "" || req.Resource == "" {
		return TokenSet{}, fmt.Errorf("oauth: incomplete authorization-code exchange request")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", req.ClientID)
	form.Set("code", req.Code)
	form.Set("code_verifier", req.Verifier)
	form.Set("redirect_uri", req.RedirectURI)
	form.Set("resource", req.Resource)
	return c.do(ctx, req.Proxy, form, true)
}

// Refresh performs a refresh-token exchange. The returned refresh token is
// authoritative and may be rotated; callers must persist it synchronously.
func (c *HTTPTokenClient) Refresh(ctx context.Context, req RefreshRequest) (TokenSet, error) {
	if req.ClientID == "" || req.RefreshToken == "" || req.Resource == "" {
		return TokenSet{}, fmt.Errorf("oauth: incomplete refresh-token request")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", req.ClientID)
	form.Set("refresh_token", req.RefreshToken)
	form.Set("resource", req.Resource)
	return c.do(ctx, req.Proxy, form, false)
}

func (c *HTTPTokenClient) do(ctx context.Context, proxy string, form url.Values, requireIDToken bool) (TokenSet, error) {
	if err := egress.ValidateEndpointURL(c.TokenURL, "OAuth token"); err != nil {
		return TokenSet{}, err
	}
	client, err := c.httpClient(proxy)
	if err != nil {
		return TokenSet{}, err
	}
	client = egress.ClientWithRedirectRejection(client)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenSet{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", UserAgent)
	response, err := client.Do(request)
	if err != nil {
		return TokenSet{}, fmt.Errorf("oauth: token endpoint request failed: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return TokenSet{}, fmt.Errorf("oauth: read token endpoint response: %w", err)
	}
	var decoded tokenEndpointResponse
	if len(body) > 0 {
		if err := json.Unmarshal(body, &decoded); err != nil {
			if response.StatusCode < 200 || response.StatusCode >= 300 {
				return TokenSet{}, fmt.Errorf("oauth: token endpoint HTTP %d (non-JSON response, possibly blocked by Cloudflare)", response.StatusCode)
			}
			return TokenSet{}, fmt.Errorf("oauth: token endpoint returned invalid JSON")
		}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := safeOAuthErrorCode(decoded.Error)
		if terminal := terminalErrorOrNil(response.StatusCode, message); terminal != nil {
			return TokenSet{}, terminal
		}
		if message == "" {
			message = http.StatusText(response.StatusCode)
		}
		return TokenSet{}, fmt.Errorf("oauth: token endpoint HTTP %d: %s", response.StatusCode, message)
	}
	if decoded.Error != "" {
		message := safeOAuthErrorCode(decoded.Error)
		if terminal := terminalErrorOrNil(response.StatusCode, message); terminal != nil {
			return TokenSet{}, terminal
		}
		if message == "" {
			message = "token endpoint error"
		}
		return TokenSet{}, fmt.Errorf("oauth: token endpoint error: %s", message)
	}
	set := TokenSet{
		AccessToken:  decoded.AccessToken,
		RefreshToken: decoded.RefreshToken,
		IDToken:      decoded.IDToken,
		TokenType:    decoded.TokenType,
		Scope:        decoded.Scope,
		ExpiresIn:    decoded.ExpiresIn,
	}
	if set.AccessToken == "" || set.RefreshToken == "" {
		return TokenSet{}, fmt.Errorf("oauth: token endpoint response is missing access_token or refresh_token")
	}
	if requireIDToken && set.IDToken == "" {
		return TokenSet{}, fmt.Errorf("oauth: token endpoint response is missing id_token")
	}
	if set.ExpiresIn <= 0 {
		return TokenSet{}, fmt.Errorf("oauth: token endpoint response has non-positive expires_in")
	}
	if !scopeIncludes(set.Scope, "chatgpt.tokens.use.direct") {
		return TokenSet{}, fmt.Errorf("oauth: token scope does not include chatgpt.tokens.use.direct")
	}
	set.ExpiresAt = c.now().Add(time.Duration(set.ExpiresIn) * time.Second)
	mergeIdentity(&set, set.IDToken, set.AccessToken)
	return set, nil
}
