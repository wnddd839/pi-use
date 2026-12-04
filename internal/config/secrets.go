package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
)

var (
	ErrEnvConflict                      = errors.New("config: setting cannot be persisted because another environment source overrides it")
	ErrNonLoopbackAdminPasswordRequired = errors.New("config: cannot disable admin password on a non-loopback listener")
)

func GenerateAPIKey() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "picx_" + hex.EncodeToString(buf), nil
}

func GenerateAdminPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func MaskSecret(secret string) string {
	if len(secret) <= 8 {
		return "***"
	}
	if len(secret) <= 16 {
		return secret[:2] + "…" + secret[len(secret)-2:]
	}
	return secret[:8] + "…" + secret[len(secret)-4:]
}

func KeyID(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:12]
}

func IsLoopbackListenAddr(addr string) bool { return loopbackListenAddr(addr) }

func ValidateAdminPassword(password string) error {
	if len(password) > 1024 {
		return errors.New("config: admin password is too long")
	}
	if strings.TrimSpace(password) != password {
		return errors.New("config: admin password must not have leading or trailing whitespace")
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return errors.New("config: admin password must not contain control characters")
		}
	}
	return nil
}

func ValidateAPIKeys(keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, errors.New("config: at least one API key is required")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == "" || len(key) > 512 || strings.ContainsAny(key, ", \t\r\n") {
			return nil, errors.New("config: API keys must be non-empty single tokens without whitespace or commas")
		}
		for _, r := range key {
			if unicode.IsControl(r) {
				return nil, errors.New("config: API keys must not contain control characters")
			}
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out, nil
}

func (c Config) envFilesOrCurrent() dotEnvFiles {
	if len(c.envFiles.paths) != 0 {
		return c.envFiles
	}
	return currentDotEnvFiles()
}

func simulateEnvValue(files dotEnvFiles, target, key, targetValue string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	key = envKeyName(key)
	for _, path := range files.paths {
		value := files.values[path][key]
		if path == target {
			value = targetValue
		}
		if value != "" {
			return value
		}
	}
	return ""
}

func (c Config) PersistAdminPassword(password string) (string, error) {
	if err := ValidateAdminPassword(password); err != nil {
		return "", err
	}
	if password == "" && !c.AllowInsecureNonLoopback && !IsLoopbackListenAddr(c.ListenAddr) {
		return "", ErrNonLoopbackAdminPasswordRequired
	}
	if strings.TrimSpace(os.Getenv("PI_CODEX_ADMIN_PASSWORD")) != "" {
		return "", fmt.Errorf("%w: PI_CODEX_ADMIN_PASSWORD is set in the process environment", ErrEnvConflict)
	}
	files := c.envFilesOrCurrent()
	target := c.EnvFilePath()
	if effective := simulateEnvValue(files, target, "PI_CODEX_ADMIN_PASSWORD", password); effective != password {
		return "", fmt.Errorf("%w: another .env file defines PI_CODEX_ADMIN_PASSWORD", ErrEnvConflict)
	}
	return target, UpsertEnvFile(target, map[string]string{"PI_CODEX_ADMIN_PASSWORD": password})
}

func (c Config) PersistAPIKeys(keys []string) (string, error) {
	clean, err := ValidateAPIKeys(keys)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(os.Getenv("PI_CODEX_API_KEYS")) != "" {
		return "", fmt.Errorf("%w: PI_CODEX_API_KEYS is set in the process environment", ErrEnvConflict)
	}
	if strings.TrimSpace(os.Getenv("PI_CODEX_API_KEY")) != "" {
		return "", fmt.Errorf("%w: PI_CODEX_API_KEY is set in the process environment", ErrEnvConflict)
	}
	files := c.envFilesOrCurrent()
	target := c.EnvFilePath()
	joined := strings.Join(clean, ",")
	if effective := simulateEnvValue(files, target, "PI_CODEX_API_KEYS", joined); effective != joined {
		return "", fmt.Errorf("%w: another .env file defines PI_CODEX_API_KEYS", ErrEnvConflict)
	}
	if legacy := simulateEnvValue(files, target, "PI_CODEX_API_KEY", ""); legacy != "" {
		return "", fmt.Errorf("%w: another .env file defines PI_CODEX_API_KEY", ErrEnvConflict)
	}
	values := map[string]string{"PI_CODEX_API_KEYS": joined}
	if files.values[target][envKeyName("PI_CODEX_API_KEY")] != "" {
		values["PI_CODEX_API_KEY"] = ""
	}
	return target, UpsertEnvFile(target, values)
}
