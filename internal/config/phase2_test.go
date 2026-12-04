package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestUpsertEnvFileRoundTripAndLoadPriority(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("# keep\nexport PI_CODEX_API_KEYS=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpsertEnvFile(path, map[string]string{"PI_CODEX_API_KEYS": "new value#1", "PI_CODEX_ADMIN_PASSWORD": "pw"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	text := string(raw)
	if !strings.Contains(text, "# keep") || !strings.Contains(text, "PI_CODEX_ADMIN_PASSWORD=pw") {
		t.Fatalf("unexpected file:\n%s", text)
	}
	values, err := parseEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if values[envKeyName("PI_CODEX_API_KEYS")] != "new value#1" {
		t.Fatalf("round trip %#v", values)
	}
}

func TestGeneratorsValidationAndIDs(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil || !strings.HasPrefix(key, "picx_") || len(key) != 53 {
		t.Fatalf("bad key %q len=%d err=%v", key, len(key), err)
	}
	pw, err := GenerateAdminPassword()
	if err != nil || len(pw) != 32 {
		t.Fatalf("bad password len=%d err=%v", len(pw), err)
	}
	if len(KeyID(key)) != 12 || MaskSecret(key) == key {
		t.Fatal("bad id/mask")
	}
	if _, err := ValidateAPIKeys([]string{"a", "a", "b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateAPIKeys([]string{"bad,key"}); err == nil {
		t.Fatal("comma accepted")
	}
	if err := ValidateAdminPassword(" bad"); err == nil {
		t.Fatal("space accepted")
	}
}

func TestPersistAdminPasswordConflictAndClear(t *testing.T) {
	cfg := Default()
	cfg.ListenAddr = "127.0.0.1:8787"
	t.Setenv("PI_CODEX_ADMIN_PASSWORD", "process")
	if _, err := cfg.PersistAdminPassword("pw"); !errors.Is(err, ErrEnvConflict) {
		t.Fatalf("expected conflict got %v", err)
	}
	cfg.ListenAddr = "0.0.0.0:8787"
	if _, err := cfg.PersistAdminPassword(""); !errors.Is(err, ErrNonLoopbackAdminPasswordRequired) {
		t.Fatalf("expected non-loopback error got %v", err)
	}
}

func TestRuntimeConcurrentRotation(t *testing.T) {
	cfg := Default()
	cfg.APIKeys = []string{"initial"}
	r := NewRuntime(cfg)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); r.SetAPIKeys([]string{"a", "b"}); r.SetAdminPassword("pw") }()
		go func() { defer wg.Done(); _ = r.APIKeys(); _ = r.AdminPassword(); _ = r.Public() }()
	}
	wg.Wait()
	if len(r.APIKeys()) != 2 || r.AdminPassword() != "pw" {
		t.Fatal("runtime did not rotate")
	}
}
