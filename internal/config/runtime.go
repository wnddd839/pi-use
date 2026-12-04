package config

import "sync"

// Runtime is the hot-reloadable, race-safe view of mutable operator credentials.
type Runtime struct {
	mu  sync.RWMutex
	cfg Config
}

func NewRuntime(cfg Config) *Runtime {
	copy := cfg
	copy.APIKeys = append([]string(nil), cfg.APIKeys...)
	return &Runtime{cfg: copy}
}

func (r *Runtime) Snapshot() Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := r.cfg
	out.APIKeys = append([]string(nil), r.cfg.APIKeys...)
	return out
}

func (r *Runtime) APIKeys() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.cfg.APIKeys...)
}

func (r *Runtime) AdminPassword() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.AdminPassword
}

func (r *Runtime) SetAPIKeys(keys []string) {
	r.mu.Lock()
	r.cfg.APIKeys = append([]string(nil), keys...)
	r.mu.Unlock()
}

func (r *Runtime) SetAdminPassword(password string) {
	r.mu.Lock()
	r.cfg.AdminPassword = password
	r.mu.Unlock()
}

func (r *Runtime) Public() map[string]any {
	cfg := r.Snapshot()
	out := cfg.Public()
	out["envFile"] = cfg.EnvFilePath()
	out["allowClearAdminPassword"] = cfg.AllowInsecureNonLoopback || IsLoopbackListenAddr(cfg.ListenAddr)
	return out
}
