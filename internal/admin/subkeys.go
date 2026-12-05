package admin

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"pi-codex/internal/apikeys"
	"pi-codex/internal/config"
)

type subKeyView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Preview   string    `json:"preview"`
	Accounts  []string  `json:"accounts"`
	Strategy  string    `json:"strategy"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

func publicSubKey(key apikeys.Key) subKeyView {
	return subKeyView{key.ID, key.Name, config.MaskSecret(key.Secret), key.Accounts, key.Strategy, key.Enabled, key.CreatedAt}
}

func (h *Handler) subKeyAction(w http.ResponseWriter, r *http.Request, path string) {
	if h.SubKeys == nil {
		writeError(w, http.StatusServiceUnavailable, "sub API key store is unavailable")
		return
	}
	id := strings.TrimPrefix(path, "/")
	switch {
	case path == "" && r.Method == http.MethodGet:
		keys := h.SubKeys.List()
		out := make([]subKeyView, 0, len(keys))
		for _, key := range keys {
			out = append(out, publicSubKey(key))
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": out})
	case path == "" && r.Method == http.MethodPost, id != "" && r.Method == http.MethodPatch:
		var input struct {
			Name     *string   `json:"name"`
			Accounts *[]string `json:"accounts"`
			Strategy *string   `json:"strategy"`
			Enabled  *bool     `json:"enabled"`
		}
		if err := decodeStrictBody(w, r, &input, min(h.maxBodyBytes(), 64<<10), true); err != nil {
			writeError(w, http.StatusBadRequest, "invalid sub key JSON: "+err.Error())
			return
		}
		if input.Accounts != nil {
			for _, id := range *input.Accounts {
				if _, ok := h.Pool.Get(strings.TrimSpace(id)); !ok {
					writeError(w, http.StatusBadRequest, "sub key accounts must exist")
					return
				}
			}
		}
		if id == "" {
			if input.Accounts == nil || input.Enabled != nil {
				writeError(w, http.StatusBadRequest, "accounts are required; new keys start enabled")
				return
			}
			var name, strategy string
			if input.Name != nil {
				name = *input.Name
			}
			if input.Strategy != nil {
				strategy = *input.Strategy
			}
			key, err := h.SubKeys.Create(name, *input.Accounts, strategy)
			if err != nil {
				writeSubKeyError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"key": publicSubKey(key), "generatedKey": key.Secret})
			return
		}
		key, err := h.SubKeys.Update(id, apikeys.Patch{Name: input.Name, Accounts: input.Accounts, Strategy: input.Strategy, Enabled: input.Enabled})
		if err != nil {
			writeSubKeyError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"key": publicSubKey(key)})
	case id != "" && r.Method == http.MethodDelete:
		if err := h.SubKeys.Delete(id); err != nil {
			writeSubKeyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func writeSubKeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apikeys.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, apikeys.ErrNotFound):
		writeError(w, http.StatusNotFound, "sub API key not found")
	default:
		writeError(w, http.StatusInternalServerError, "could not save sub API keys")
	}
}
