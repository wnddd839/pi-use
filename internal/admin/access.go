package admin

import (
	"encoding/json"
	"errors"
	"net/http"

	"pi-codex/internal/config"
)

func (h *Handler) adminPassword() string {
	if h.Runtime != nil {
		return h.Runtime.AdminPassword()
	}
	return h.AdminPassword
}

func (h *Handler) runtimeSnapshot() config.Config {
	if h.Runtime != nil {
		return h.Runtime.Snapshot()
	}
	if cfg, ok := h.ConfigInfo["_config"].(config.Config); ok {
		return cfg
	}
	return config.Default()
}

func (h *Handler) configPublic() map[string]any {
	if h.Runtime != nil {
		return h.Runtime.Public()
	}
	out := map[string]any{}
	for key, value := range h.ConfigInfo {
		out[key] = value
	}
	return out
}

func (h *Handler) clientConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := h.runtimeSnapshot()
	keys := cfg.APIKeys
	if h.Runtime != nil {
		keys = h.Runtime.APIKeys()
	}
	list := make([]map[string]string, 0, len(keys))
	for _, key := range keys {
		list = append(list, map[string]string{"id": config.KeyID(key), "preview": config.MaskSecret(key), "key": key})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"baseUrl": "/v1", "responsesUrl": "/v1/responses", "chatCompletionsUrl": "/v1/chat/completions", "modelsUrl": "/v1/models",
		"apiKeyConfigured": len(keys) > 0, "apiKeys": list,
		"adminPasswordEnabled": h.adminPassword() != "", "allowClearAdminPassword": cfg.AllowInsecureNonLoopback || config.IsLoopbackListenAddr(cfg.ListenAddr),
		"envFile": cfg.EnvFilePath(),
	})
}

func (h *Handler) recheckAuth(w http.ResponseWriter, r *http.Request) bool {
	if h.adminPassword() == "" && !h.loopbackBrowserRequestAllowed(r) {
		writeError(w, http.StatusForbidden, "loopback browser context required")
		return false
	}
	if !h.authorized(r) {
		writeError(w, http.StatusUnauthorized, "admin authentication required")
		return false
	}
	return true
}

func (h *Handler) generateAPIKey(w http.ResponseWriter, r *http.Request) {
	h.envMu.Lock()
	defer h.envMu.Unlock()
	if !h.recheckAuth(w, r) {
		return
	}
	var input struct {
		Mode string `json:"mode"`
	}
	_ = h.decodeBody(w, r, &input)
	mode := input.Mode
	if mode == "" {
		mode = "replace"
	}
	if mode != "add" && mode != "replace" {
		writeError(w, http.StatusBadRequest, "mode must be add or replace")
		return
	}
	key, err := config.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := h.runtimeSnapshot()
	keys := cfg.APIKeys
	if h.Runtime != nil {
		keys = h.Runtime.APIKeys()
	}
	if mode == "replace" || len(keys) == 0 {
		keys = []string{key}
	} else {
		keys = append(keys, key)
	}
	if _, err := cfg.PersistAPIKeys(keys); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, config.ErrEnvConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	if h.Runtime != nil {
		h.Runtime.SetAPIKeys(keys)
	}
	h.clientConfigWithGenerated(w, key)
}

func (h *Handler) clientConfigWithGenerated(w http.ResponseWriter, key string) {
	cfg := h.runtimeSnapshot()
	keys := cfg.APIKeys
	if h.Runtime != nil {
		keys = h.Runtime.APIKeys()
	}
	list := make([]map[string]string, 0, len(keys))
	for _, item := range keys {
		list = append(list, map[string]string{"id": config.KeyID(item), "preview": config.MaskSecret(item), "key": item})
	}
	writeJSON(w, http.StatusOK, map[string]any{"apiKeys": list, "generatedKey": key, "envFile": cfg.EnvFilePath()})
}

func (h *Handler) deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	h.envMu.Lock()
	defer h.envMu.Unlock()
	if !h.recheckAuth(w, r) {
		return
	}
	var input struct{ ID, Key string }
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid delete JSON")
		return
	}
	cfg := h.runtimeSnapshot()
	keys := cfg.APIKeys
	if h.Runtime != nil {
		keys = h.Runtime.APIKeys()
	}
	kept := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == input.Key || (input.ID != "" && config.KeyID(key) == input.ID) {
			continue
		}
		kept = append(kept, key)
	}
	if len(kept) == len(keys) {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	if len(kept) == 0 {
		writeError(w, http.StatusBadRequest, "cannot delete the last API key")
		return
	}
	if _, err := cfg.PersistAPIKeys(kept); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, config.ErrEnvConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	if h.Runtime != nil {
		h.Runtime.SetAPIKeys(kept)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "envFile": cfg.EnvFilePath()})
}

func (h *Handler) adminPasswordStatus(w http.ResponseWriter, _ *http.Request) {
	cfg := h.runtimeSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{"enabled": h.adminPassword() != "", "allowClear": cfg.AllowInsecureNonLoopback || config.IsLoopbackListenAddr(cfg.ListenAddr), "envFile": cfg.EnvFilePath()})
}

func (h *Handler) setAdminPassword(w http.ResponseWriter, r *http.Request) {
	h.envMu.Lock()
	defer h.envMu.Unlock()
	if !h.recheckAuth(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var input struct {
		Password *string `json:"password"`
		Generate bool    `json:"generate"`
	}
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid admin password JSON")
		return
	}
	if (input.Password == nil) == !input.Generate {
		writeError(w, http.StatusBadRequest, "provide exactly one of password or generate")
		return
	}
	password, generated := "", false
	if input.Generate {
		var err error
		password, err = config.GenerateAdminPassword()
		generated = true
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		password = *input.Password
	}
	cfg := h.runtimeSnapshot()
	if _, err := cfg.PersistAdminPassword(password); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, config.ErrEnvConflict) {
			status = http.StatusConflict
		}
		if errors.Is(err, config.ErrNonLoopbackAdminPasswordRequired) {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	if h.Runtime != nil {
		h.Runtime.SetAdminPassword(password)
	} else {
		h.AdminPassword = password
	}
	response := map[string]any{"enabled": password != "", "envFile": cfg.EnvFilePath()}
	if generated {
		response["password"] = password
	}
	writeJSON(w, http.StatusOK, response)
}
