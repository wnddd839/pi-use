// Package oauth implements OpenAI's official Sign in with ChatGPT agent OAuth
// flow: dynamic client registration callback parameters, PKCE, token exchange,
// refresh, and loopback/manual callback completion.
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"pi-codex/internal/egress"
)

const (
	// Scope is the exact official SIWC scope set.
	Scope = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	// DynamicClientID is the public client ID used before OpenAI issues the
	// per-account oaiapp_ client ID in the redirect callback.
	DynamicClientID = "dynamic_agent_client"
)

// TokenSet is a validated OAuth token response plus display identity claims.
type TokenSet struct {
	AccessToken      string
	RefreshToken     string
	IDToken          string
	TokenType        string
	Scope            string
	ExpiresIn        int64
	ExpiresAt        time.Time
	Email            string
	Subject          string
	Name             string
	ChatGPTAccountID string
}

// ExchangeRequest is an authorization-code exchange.
type ExchangeRequest struct {
	ClientID    string
	Code        string
	Verifier    string
	RedirectURI string
	Resource    string
	Proxy       string
}

// RefreshRequest is a refresh-token exchange.
type RefreshRequest struct {
	ClientID     string
	RefreshToken string
	Resource     string
	Proxy        string
}

// TokenClient performs OAuth token endpoint operations.
type TokenClient interface {
	Exchange(ctx context.Context, req ExchangeRequest) (TokenSet, error)
	Refresh(ctx context.Context, req RefreshRequest) (TokenSet, error)
}

// HTTPTokenClient is the production pure-stdlib token endpoint client.
type HTTPTokenClient struct {
	TokenURL string
	Now      func() time.Time
	// ClientForProxy is injectable for tests. nil means egress.Client.
	ClientForProxy func(proxy string) (*http.Client, error)
}

// NewHTTPTokenClient constructs a SIWC agent token client for tokenURL.
func NewHTTPTokenClient(tokenURL string) *HTTPTokenClient {
	return &HTTPTokenClient{TokenURL: tokenURL, Now: time.Now}
}

func (c *HTTPTokenClient) httpClient(proxy string) (*http.Client, error) {
	if c.ClientForProxy != nil {
		return c.ClientForProxy(proxy)
	}
	return egress.Client(proxy, 30*time.Second)
}

func (c *HTTPTokenClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func randomToken(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// RandomHostID generates a lowercase RFC 4122 UUIDv4 for per-account
// ext_agent_host_id isolation.
func RandomHostID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	text := hex.EncodeToString(buf[:])
	return text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:32], nil
}

// ParseJWTClaims decodes a JWT payload without verifying it. It is used only
// for display/deduplication metadata after the token endpoint has issued the
// token over TLS; it is never used as an authorization decision.
func ParseJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("oauth: JWT does not have three segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Some providers pad JWT segments even though RFC 7515 uses raw base64url.
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, fmt.Errorf("oauth: decode JWT payload: %w", err)
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("oauth: parse JWT payload: %w", err)
	}
	return claims, nil
}

func identityFromClaims(claims map[string]any) (email, subject, name, accountID string) {
	email, _ = claims["email"].(string)
	subject, _ = claims["sub"].(string)
	name, _ = claims["name"].(string)
	if profile, ok := claims["https://api.openai.com/profile"].(map[string]any); ok {
		if email == "" {
			email, _ = profile["email"].(string)
		}
		if name == "" {
			name, _ = profile["name"].(string)
		}
	}
	if auth, ok := claims["https://api.openai.com/auth"].(map[string]any); ok {
		accountID, _ = auth["chatgpt_account_id"].(string)
	}
	return email, subject, name, accountID
}

func mergeIdentity(dst *TokenSet, tokens ...string) {
	for _, token := range tokens {
		claims, err := ParseJWTClaims(token)
		if err != nil {
			continue
		}
		email, subject, name, accountID := identityFromClaims(claims)
		if dst.Email == "" {
			dst.Email = email
		}
		if dst.Subject == "" {
			dst.Subject = subject
		}
		if dst.Name == "" {
			dst.Name = name
		}
		if dst.ChatGPTAccountID == "" {
			dst.ChatGPTAccountID = accountID
		}
	}
}

func scopeIncludes(scope, required string) bool {
	for _, part := range strings.Fields(scope) {
		if part == required {
			return true
		}
	}
	return false
}
