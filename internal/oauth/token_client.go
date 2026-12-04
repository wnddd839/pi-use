package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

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
	if strings.TrimSpace(c.TokenURL) == "" {
		return TokenSet{}, fmt.Errorf("oauth: token URL is empty")
	}
	client, err := c.httpClient(proxy)
	if err != nil {
		return TokenSet{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenSet{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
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
			return TokenSet{}, fmt.Errorf("oauth: token endpoint returned invalid JSON")
		}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := decoded.ErrorDesc
		if message == "" {
			message = decoded.Error
		}
		if message == "" {
			message = http.StatusText(response.StatusCode)
		}
		return TokenSet{}, fmt.Errorf("oauth: token endpoint HTTP %d: %s", response.StatusCode, message)
	}
	if decoded.Error != "" {
		message := decoded.ErrorDesc
		if message == "" {
			message = decoded.Error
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
