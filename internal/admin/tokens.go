package admin

import (
	"errors"
	"io"
	"net/http"

	"pi-codex/internal/pool"
)

func (h *Handler) accountTokens(w http.ResponseWriter, r *http.Request) {
	if h.adminPassword() == "" {
		writeError(w, http.StatusForbidden, "登录态迁移需要先设置管理密码")
		return
	}
	if r.Method == http.MethodGet {
		body, err := h.Pool.ExportTokens()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not export login state")
			return
		}
		writeJSONAttachment(w, "pi-codex-tokens-v1.json", body)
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
