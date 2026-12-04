package config

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"pi-codex/internal/atomicwrite"
)

var envFileMu sync.Mutex

type dotEnvFiles struct {
	paths    []string
	explicit bool
	values   map[string]map[string]string
}

func defaultStatePath() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".pi-codex", "state.json")
	}
	return "pi-codex-state.json"
}

// DefaultEnvFilePath is the portable fallback beside state.json.
func DefaultEnvFilePath() string {
	return filepath.Join(filepath.Dir(defaultStatePath()), "pi-codex.env")
}

func envFileCandidates() []string {
	out := make([]string, 0, 5)
	if cwd, err := os.Getwd(); err == nil {
		out = append(out, filepath.Join(cwd, ".env"))
		if parent, err := filepath.Abs(filepath.Join(cwd, "..", ".env")); err == nil {
			out = append(out, parent)
		}
	}
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Join(filepath.Dir(exe), ".env"))
	}
	out = append(out, DefaultEnvFilePath())
	return out
}

func currentDotEnvFiles() dotEnvFiles {
	paths := envFileCandidates()
	explicit := false
	if custom := strings.TrimSpace(os.Getenv("PI_CODEX_ENV_FILE")); custom != "" {
		paths = append([]string{custom}, paths...)
		explicit = true
	}
	seen := map[string]bool{}
	unique := make([]string, 0, len(paths))
	for _, path := range paths {
		abs, err := filepath.Abs(path)
		if err == nil {
			path = abs
		}
		key := path
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if !seen[key] {
			seen[key] = true
			unique = append(unique, path)
		}
	}
	files := dotEnvFiles{paths: unique, explicit: explicit, values: make(map[string]map[string]string)}
	for _, path := range unique {
		values, err := parseEnvFile(path)
		if err == nil {
			files.values[path] = values
		}
	}
	return files
}

func parseEnvFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	out := make(map[string]string)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		out[envKeyName(strings.TrimSpace(key))] = unquoteEnvValue(strings.TrimSpace(value))
	}
	return out, scanner.Err()
}

func envKeyName(key string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(key)
	}
	return key
}

func unquoteEnvValue(value string) string {
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
		inner := value[1 : len(value)-1]
		if value[0] == '"' {
			inner = strings.NewReplacer(`\`, `\`, `\"`, `"`, `\r`, "\r", `\n`, "\n").Replace(inner)
		}
		return inner
	}
	if index := strings.Index(value, " #"); index >= 0 {
		return strings.TrimSpace(value[:index])
	}
	return value
}

func (files dotEnvFiles) lookup(key string) string {
	key = envKeyName(key)
	for _, path := range files.paths {
		if value := files.values[path][key]; value != "" {
			return value
		}
	}
	return ""
}

func (files dotEnvFiles) writePath() string {
	if len(files.paths) == 0 {
		return DefaultEnvFilePath()
	}
	if files.explicit {
		return files.paths[0]
	}
	for _, path := range files.paths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return DefaultEnvFilePath()
}

// ResolveEnvFilePath returns the process-wide env persistence target.
func ResolveEnvFilePath() string { return currentDotEnvFiles().writePath() }

// EnvFilePath returns this configuration's env persistence target.
func (c Config) EnvFilePath() string {
	files := c.envFiles
	if len(files.paths) == 0 {
		files = currentDotEnvFiles()
	}
	return files.writePath()
}

// UpsertEnvFile atomically updates keys while preserving comments and unrelated lines.
func UpsertEnvFile(path string, values map[string]string) error {
	if strings.TrimSpace(path) == "" {
		return os.ErrInvalid
	}
	envFileMu.Lock()
	defer envFileMu.Unlock()
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	var existing []string
	if raw, err := os.ReadFile(path); err == nil {
		text := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n")
		existing = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	} else if !os.IsNotExist(err) {
		return err
	}
	pending := make(map[string]string)
	for key, value := range values {
		key = strings.TrimSpace(key)
		if key != "" {
			pending[key] = value
		}
	}
	out := make([]string, 0, len(existing)+len(pending)+1)
	seen := make(map[string]bool)
	for _, line := range existing {
		trimmed := strings.TrimSpace(line)
		work := strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		key, _, ok := strings.Cut(work, "=")
		key = strings.TrimSpace(key)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || !ok || key == "" {
			out = append(out, line)
			continue
		}
		replaced := false
		for pendingKey, value := range pending {
			if envKeyName(pendingKey) == envKeyName(key) {
				out = append(out, pendingKey+"="+escapeEnvValue(value))
				seen[pendingKey] = true
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, line)
		}
	}
	keys := make([]string, 0, len(pending))
	for key := range pending {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, key+"="+escapeEnvValue(pending[key]))
	}
	return atomicwrite.Write(path, []byte(strings.Join(out, "\n")+"\n"), 0o600)
}

func escapeEnvValue(value string) string {
	if value == "" {
		return ""
	}
	if strings.ContainsAny(value, " \t#\"'`\r\n\\") {
		escaped := strings.ReplaceAll(value, `\`, `\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		escaped = strings.ReplaceAll(escaped, "\r", `\r`)
		escaped = strings.ReplaceAll(escaped, "\n", `\n`)
		return `"` + escaped + `"`
	}
	return value
}
