package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadDefaultsAndOverrides(t *testing.T) {
	cfg, err := LoadEnv(env(map[string]string{
		"PI_CODEX_LISTEN_ADDR":         "127.0.0.1:9999",
		"PI_CODEX_STATE_FILE":          "state.json",
		"PI_CODEX_API_KEYS":            " one, two ,,three ",
		"PI_CODEX_ADMIN_PASSWORD":      "secret",
		"PI_CODEX_MAX_BODY_BYTES":      "1024",
		"PI_CODEX_RETRY_BUDGET":        "5",
		"PI_CODEX_MODELS_CACHE_TTL":    "2m",
		"PI_CODEX_SESSION_TTL":         "1h",
		"PI_CODEX_UPSTREAM_BASE_URL":   "https://upstream.test/v1/",
		"PI_CODEX_OAUTH_CALLBACK_ADDR": "127.0.0.1:1456",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:9999" || len(cfg.APIKeys) != 3 || cfg.MaxBodyBytes != 1024 || cfg.RetryBudget != 5 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.ModelsCacheTTL != 2*time.Minute || cfg.SessionTTL != time.Hour {
		t.Fatalf("unexpected durations: %+v", cfg)
	}
	if cfg.UpstreamBaseURL != "https://upstream.test/v1" {
		t.Fatalf("trailing slash was not normalized: %q", cfg.UpstreamBaseURL)
	}
}

func TestPublicRedactsSecrets(t *testing.T) {
	cfg, err := LoadEnv(env(map[string]string{
		"PI_CODEX_API_KEYS":       "top-secret",
		"PI_CODEX_ADMIN_PASSWORD": "admin-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := json.Marshal(cfg.Public())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), "top-secret") || strings.Contains(string(serialized), "admin-secret") {
		t.Fatalf("public config leaked secrets: %s", serialized)
	}
	if cfg.Public()["apiKeyConfigured"] != true || cfg.Public()["adminConfigured"] != true {
		t.Fatalf("secret booleans missing: %+v", cfg.Public())
	}
}

func TestInvalidEnvRejected(t *testing.T) {
	if _, err := LoadEnv(env(map[string]string{"PI_CODEX_RETRY_BUDGET": "0"})); err == nil {
		t.Fatal("expected retry budget validation error")
	}
	if _, err := LoadEnv(env(map[string]string{"PI_CODEX_MODELS_CACHE_TTL": "bogus"})); err == nil {
		t.Fatal("expected duration validation error")
	}
}

func TestNonLoopbackRequiresAdminPasswordUnlessExplicitOptIn(t *testing.T) {
	if _, err := LoadEnv(env(map[string]string{"PI_CODEX_LISTEN_ADDR": "0.0.0.0:8080"})); err == nil {
		t.Fatal("non-loopback listen without admin password was accepted")
	}
	if _, err := LoadEnv(env(map[string]string{"PI_CODEX_LISTEN_ADDR": "0.0.0.0:8080", "PI_CODEX_ALLOW_INSECURE_NON_LOOPBACK": "true"})); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnv(env(map[string]string{"PI_CODEX_LISTEN_ADDR": "0.0.0.0:8080", "PI_CODEX_ADMIN_PASSWORD": "secret"})); err != nil {
		t.Fatal(err)
	}
}
