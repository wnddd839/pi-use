// Package config contains pi-codex runtime configuration. It intentionally
// uses only environment variables and the standard library.
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"pi-codex/internal/egress"
)

const (
	DefaultListenAddr        = "127.0.0.1:8787"
	DefaultOAuthCallbackAddr = "127.0.0.1:1455"
	DefaultAgentNameHint     = "Pi"
	DefaultUpstreamBaseURL   = "https://api.openai.com/v1"
	DefaultAuthorizeURL      = "https://auth.openai.com/api/accounts/authorize"
	DefaultTokenURL          = "https://auth.openai.com/api/accounts/oauth/token"
	DefaultResource          = "https://api.openai.com/v1"
	DefaultUsageURL          = "https://chatgpt.com/backend-api/wham/usage"
	DefaultSessionURL        = "https://chatgpt.com/api/auth/session"
	DefaultOAuthRedirectURI  = "http://127.0.0.1:1455/auth/callback"
	DefaultMaxBodyBytes      = int64(32 << 20)
	DefaultRetryBudget       = 3
)

// Config is the complete service configuration. Secret fields are never
// included in Public().
type Config struct {
	envFiles                 dotEnvFiles
	ListenAddr               string
	StatePath                string
	APIKeys                  []string
	AdminPassword            string
	OAuthCallbackAddr        string
	OAuthRedirectURI         string
	AgentNameHint            string
	UpstreamBaseURL          string
	AuthorizeURL             string
	TokenURL                 string
	OAuthResource            string
	UsageURL                 string
	SessionURL               string
	MaxBodyBytes             int64
	RetryBudget              int
	ModelsCacheTTL           time.Duration
	SessionTTL               time.Duration
	ShutdownTimeout          time.Duration
	UpstreamIdleTimeout      time.Duration
	AllowInsecureNonLoopback bool
}

// Default returns production defaults. State is kept outside the working
// directory when a home directory is available so source checkouts do not
// accidentally collect credentials.
func Default() Config {
	statePath := defaultStatePath()
	return Config{
		ListenAddr:          DefaultListenAddr,
		StatePath:           statePath,
		OAuthCallbackAddr:   DefaultOAuthCallbackAddr,
		AgentNameHint:       DefaultAgentNameHint,
		UpstreamBaseURL:     DefaultUpstreamBaseURL,
		AuthorizeURL:        DefaultAuthorizeURL,
		TokenURL:            DefaultTokenURL,
		OAuthResource:       DefaultResource,
		UsageURL:            DefaultUsageURL,
		SessionURL:          DefaultSessionURL,
		MaxBodyBytes:        DefaultMaxBodyBytes,
		RetryBudget:         DefaultRetryBudget,
		ModelsCacheTTL:      time.Minute,
		SessionTTL:          24 * time.Hour,
		ShutdownTimeout:     10 * time.Second,
		UpstreamIdleTimeout: 5 * time.Minute,
		OAuthRedirectURI:    DefaultOAuthRedirectURI,
	}
}

// Load reads process environment first and then unresolved values from dotenv files.
func Load() (Config, error) {
	files := currentDotEnvFiles()
	getenv := func(key string) string {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
		return files.lookup(key)
	}
	cfg, err := LoadEnv(getenv)
	cfg.envFiles = files
	return cfg, err
}

// LoadEnv is Load with an injectable environment lookup for tests.
func LoadEnv(getenv func(string) string) (Config, error) {
	c := Default()
	setString(getenv, "PI_CODEX_LISTEN_ADDR", &c.ListenAddr)
	setString(getenv, "PI_CODEX_STATE_FILE", &c.StatePath)
	setString(getenv, "PI_CODEX_ADMIN_PASSWORD", &c.AdminPassword)
	setString(getenv, "PI_CODEX_OAUTH_CALLBACK_ADDR", &c.OAuthCallbackAddr)
	setString(getenv, "PI_CODEX_OAUTH_REDIRECT_URI", &c.OAuthRedirectURI)
	setString(getenv, "PI_CODEX_AGENT_NAME_HINT", &c.AgentNameHint)
	setString(getenv, "PI_CODEX_UPSTREAM_BASE_URL", &c.UpstreamBaseURL)
	setString(getenv, "PI_CODEX_AUTH_AUTHORIZE_URL", &c.AuthorizeURL)
	setString(getenv, "PI_CODEX_AUTH_TOKEN_URL", &c.TokenURL)
	setString(getenv, "PI_CODEX_OAUTH_RESOURCE", &c.OAuthResource)
	setString(getenv, "PI_CODEX_CHATGPT_USAGE_URL", &c.UsageURL)
	setString(getenv, "PI_CODEX_CHATGPT_SESSION_URL", &c.SessionURL)
	if raw := strings.TrimSpace(getenv("PI_CODEX_API_KEYS")); raw != "" {
		c.APIKeys = splitCSV(raw)
	} else if raw = strings.TrimSpace(getenv("PI_CODEX_API_KEY")); raw != "" {
		c.APIKeys = []string{raw}
	}
	var err error
	if c.MaxBodyBytes, err = int64Env(getenv, "PI_CODEX_MAX_BODY_BYTES", c.MaxBodyBytes); err != nil {
		return Config{}, err
	}
	if c.RetryBudget, err = intEnv(getenv, "PI_CODEX_RETRY_BUDGET", c.RetryBudget); err != nil {
		return Config{}, err
	}
	if c.ModelsCacheTTL, err = durationEnv(getenv, "PI_CODEX_MODELS_CACHE_TTL", c.ModelsCacheTTL); err != nil {
		return Config{}, err
	}
	if c.SessionTTL, err = durationEnv(getenv, "PI_CODEX_SESSION_TTL", c.SessionTTL); err != nil {
		return Config{}, err
	}
	if c.ShutdownTimeout, err = durationEnv(getenv, "PI_CODEX_SHUTDOWN_TIMEOUT", c.ShutdownTimeout); err != nil {
		return Config{}, err
	}
	if c.UpstreamIdleTimeout, err = durationEnv(getenv, "PI_CODEX_UPSTREAM_IDLE_TIMEOUT", c.UpstreamIdleTimeout); err != nil {
		return Config{}, err
	}
	if raw := strings.TrimSpace(getenv("PI_CODEX_ALLOW_INSECURE_NON_LOOPBACK")); raw != "" {
		parsed, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			return Config{}, fmt.Errorf("config: PI_CODEX_ALLOW_INSECURE_NON_LOOPBACK must be a boolean: %w", parseErr)
		}
		c.AllowInsecureNonLoopback = parsed
	}
	c.UpstreamBaseURL = strings.TrimRight(c.UpstreamBaseURL, "/")
	if c.ListenAddr == "" || c.StatePath == "" || c.OAuthCallbackAddr == "" {
		return Config{}, fmt.Errorf("config: listen address, state file, and OAuth callback address must be non-empty")
	}
	if c.MaxBodyBytes <= 0 {
		return Config{}, fmt.Errorf("config: PI_CODEX_MAX_BODY_BYTES must be positive")
	}
	if c.RetryBudget <= 0 {
		return Config{}, fmt.Errorf("config: PI_CODEX_RETRY_BUDGET must be positive")
	}
	if c.ModelsCacheTTL <= 0 || c.SessionTTL <= 0 || c.ShutdownTimeout <= 0 || c.UpstreamIdleTimeout <= 0 {
		return Config{}, fmt.Errorf("config: durations must be positive")
	}
	for name, value := range map[string]string{
		"PI_CODEX_UPSTREAM_BASE_URL":   c.UpstreamBaseURL,
		"PI_CODEX_AUTH_AUTHORIZE_URL":  c.AuthorizeURL,
		"PI_CODEX_AUTH_TOKEN_URL":      c.TokenURL,
		"PI_CODEX_OAUTH_RESOURCE":      c.OAuthResource,
		"PI_CODEX_CHATGPT_USAGE_URL":   c.UsageURL,
		"PI_CODEX_CHATGPT_SESSION_URL": c.SessionURL,
	} {
		if err := egress.ValidateEndpointURL(value, name); err != nil {
			return Config{}, err
		}
	}
	if !loopbackListenAddr(c.OAuthCallbackAddr) {
		return Config{}, fmt.Errorf("config: PI_CODEX_OAUTH_CALLBACK_ADDR must bind a loopback address")
	}
	if err := validateLoopbackRedirectURI(c.OAuthRedirectURI); err != nil {
		return Config{}, err
	}
	if c.AdminPassword == "" && !c.AllowInsecureNonLoopback && !loopbackListenAddr(c.ListenAddr) {
		return Config{}, fmt.Errorf("config: refusing non-loopback PI_CODEX_LISTEN_ADDR without PI_CODEX_ADMIN_PASSWORD (set PI_CODEX_ALLOW_INSECURE_NON_LOOPBACK=true to override)")
	}
	return c, nil
}

func loopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return false
	}
	return egress.IsLoopbackHost(host)
}

func validateLoopbackRedirectURI(raw string) error {
	if err := egress.ValidateEndpointURL(raw, "PI_CODEX_OAUTH_REDIRECT_URI"); err != nil {
		return err
	}
	if !egress.IsLoopbackHost(strings.Split(strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://"), "/")[0]) {
		return fmt.Errorf("config: PI_CODEX_OAUTH_REDIRECT_URI must use a loopback authority")
	}
	return nil
}

func setString(getenv func(string) string, key string, dst *string) {
	if value := strings.TrimSpace(getenv(key)); value != "" {
		*dst = value
	}
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func int64Env(getenv func(string) string, key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("config: %s must be an integer: %w", key, err)
	}
	return value, nil
}

func intEnv(getenv func(string) string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s must be an integer: %w", key, err)
	}
	return value, nil
}

func durationEnv(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s must be a Go duration such as 60s: %w", key, err)
	}
	return value, nil
}

// Public returns a redacted view suitable for the admin overview endpoint.
func (c Config) Public() map[string]any {
	return map[string]any{
		"listenAddr":          c.ListenAddr,
		"statePath":           c.StatePath,
		"apiKeyConfigured":    len(c.APIKeys) > 0,
		"apiKeyCount":         len(c.APIKeys),
		"adminConfigured":     c.AdminPassword != "",
		"oauthCallbackAddr":   c.OAuthCallbackAddr,
		"agentNameHint":       c.AgentNameHint,
		"upstreamBaseUrl":     c.UpstreamBaseURL,
		"authorizeUrl":        c.AuthorizeURL,
		"tokenUrl":            c.TokenURL,
		"oauthResource":       c.OAuthResource,
		"usageUrl":            c.UsageURL,
		"sessionUrl":          c.SessionURL,
		"maxBodyBytes":        c.MaxBodyBytes,
		"retryBudget":         c.RetryBudget,
		"modelsCacheTtl":      c.ModelsCacheTTL.String(),
		"sessionTtl":          c.SessionTTL.String(),
		"upstreamIdleTimeout": c.UpstreamIdleTimeout.String(),
		"oauthRedirectUri":    c.OAuthRedirectURI,
	}
}
