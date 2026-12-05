package admin

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"pi-codex/internal/pool"
)

func exportQueryIDs(r *http.Request) (url.Values, []string, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	seen := make(map[string]bool)
	for _, id := range query["id"] {
		if strings.TrimSpace(id) == "" {
			return nil, nil, errors.New("empty account ID")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return query, ids, nil
}

func safeExportSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == '@' || r == ' ' {
			b.WriteByte('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	slug := strings.Trim(b.String(), ".-_")
	if slug == "" {
		return "account"
	}
	return slug
}

func (h *Handler) accountTokens(w http.ResponseWriter, r *http.Request) {
	if h.adminPassword() == "" {
		writeError(w, http.StatusForbidden, "登录态迁移需要先设置管理密码")
		return
	}
	if r.Method == http.MethodGet {
		_, ids, err := exportQueryIDs(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid export query")
			return
		}
		body, err := h.Pool.ExportTokens(ids...)
		switch {
		case errors.Is(err, os.ErrNotExist):
			writeError(w, http.StatusNotFound, "account not found")
			return
		case errors.Is(err, pool.ErrIncompleteAccount):
			writeError(w, http.StatusBadRequest, "该账号登录凭据不完整，无法导出登录态")
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, "could not export login state")
			return
		}
		filename := "pi-codex-tokens-v1.json"
		if len(ids) == 1 {
			filename = "pi-codex-token-" + safeExportSlug(ids[0]) + ".json"
		}
		writeJSONAttachment(w, filename, body)
		return
	}

	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxBodyBytes()))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "登录态文件超出请求大小限制")
			return
		}
		writeError(w, http.StatusBadRequest, "无法读取登录态文件")
		return
	}
	h.importTokenData(w, body)
}

func (h *Handler) importTokenData(w http.ResponseWriter, body []byte) {
	if h.adminPassword() == "" {
		writeError(w, http.StatusForbidden, "登录态迁移需要先设置管理密码")
		return
	}
	result, err := h.Pool.ImportTokens(body)
	switch {
	case errors.Is(err, pool.ErrInvalidTokenFile):
		writeError(w, http.StatusBadRequest, "请选择由 pi-codex 导出的登录态 JSON（版本 1）")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "导入未完成，检查账号列表后可重试")
	default:
		writeJSON(w, http.StatusOK, struct {
			pool.ImportResult
			TokenFile bool `json:"tokenFile"`
		}{ImportResult: result, TokenFile: true})
	}
}
