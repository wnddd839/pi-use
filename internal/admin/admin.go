// Package admin implements the secret-safe management API and embeds the
// single-file offline admin dashboard.
package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/apikeys"
	"pi-codex/internal/config"
	"pi-codex/internal/egress"
	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/proxies"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

//go:embed index.html
var indexHTML []byte

// Handler owns all /admin/api endpoints. It is safe for concurrent use.
type Handler struct {
	Pool              *pool.Pool
	OAuth             *oauth.Manager
	Quota             *quota.Client
	Gateway           *gateway.Service
	AdminPassword     string
	ConfigInfo        map[string]any
	CallbackListening func() bool
	MaxBodyBytes      int64
	Runtime           *config.Runtime
	Proxies           *proxies.File
	SubKeys           *apikeys.Store
	ProbeEndpoint     string
	envMu             sync.Mutex
	passwordMu        sync.RWMutex
	quotaRefreshes    sync.Map // account ID -> completion channel for the active refresh
}

func (h *Handler) maxBodyBytes() int64 {
	if h.MaxBodyBytes > 0 {
		return h.MaxBodyBytes
	}
	return 32 << 20
}

// Index serves the embedded single-file UI.
func (h *Handler) Index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

func constantTimeEqual(secret, candidate string) bool {
	if secret == "" || candidate == "" {
		return false
	}
	secretHash := sha256.Sum256([]byte(secret))
	candidateHash := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(secretHash[:], candidateHash[:]) == 1
}

func (h *Handler) authorized(r *http.Request) bool {
	if h.adminPassword() == "" {
		return true
	}
	candidates := make([]string, 0, 3)
	if authorization := r.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
		candidates = append(candidates, strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer ")))
	}
	if value := r.Header.Get("X-Admin-Password"); value != "" {
		candidates = append(candidates, value)
	}
	if _, password, ok := r.BasicAuth(); ok {
		candidates = append(candidates, password)
	}
	allowed := 0
	for _, candidate := range candidates {
		if constantTimeEqual(h.adminPassword(), candidate) {
			allowed = 1
		}
	}
	return allowed == 1
}

func (h *Handler) loopbackBrowserRequestAllowed(r *http.Request) bool {
	host := r.Host
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	return !crossOriginMutation(r, false)
}

// crossOriginMutation reports whether a mutating request carries browser
// provenance metadata proving it did not originate from this admin origin.
func crossOriginMutation(r *http.Request, authenticatedBearer bool) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return false
	}
	fetchSite := strings.ToLower(r.Header.Get("Sec-Fetch-Site"))
	switch fetchSite {
	case "", "same-origin", "none":
	default:
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		originURL, err := url.Parse(origin)
		if err != nil || (originURL.Scheme != "http" && originURL.Scheme != "https") ||
			originURL.Hostname() == "" || originURL.User != nil || originURL.Path != "" ||
			originURL.RawQuery != "" || originURL.ForceQuery || originURL.Fragment != "" {
			return true
		}
		requestScheme := "http"
		if r.TLS != nil {
			requestScheme = "https"
		}
		if !strings.EqualFold(originURL.Scheme, requestScheme) || !strings.EqualFold(originURL.Host, r.Host) {
			// The admin UI sends an explicit bearer and browsers determine
			// Sec-Fetch-Site before a reverse proxy rewrites scheme or Host.
			// Do not infer trust from X-Forwarded-* or ambient Basic auth.
			return !authenticatedBearer || fetchSite != "same-origin"
		}
	}
	return false
}

// ServeHTTP handles the API subtree. Authentication is mandatory whenever an
// admin password is configured; the embedded UI itself is public but inert
// without that password.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.adminPassword() == "" && !h.loopbackBrowserRequestAllowed(r) {
		writeError(w, http.StatusForbidden, "loopback host and same-origin browser context required when admin authentication is disabled")
		return
	}
	bearer, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if crossOriginMutation(r, hasBearer && constantTimeEqual(h.adminPassword(), strings.TrimSpace(bearer))) {
		writeError(w, http.StatusForbidden, "cross-origin admin mutations are rejected")
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="pi-codex-admin"`)
		writeError(w, http.StatusUnauthorized, "admin authentication required")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/admin/api")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/overview" && r.Method == http.MethodGet:
		h.overview(w, r)
	case path == "/accounts" && r.Method == http.MethodGet:
		h.accounts(w, r)
	case path == "/oauth/start" && r.Method == http.MethodPost:
		h.oauthStart(w, r)
	case path == "/oauth/status" && r.Method == http.MethodGet:
		h.oauthStatus(w, r)
	case path == "/oauth/complete" && r.Method == http.MethodPost:
		h.oauthComplete(w, r)
	case path == "/models" && r.Method == http.MethodGet:
		h.models(w, r)
	case path == "/recovery-model" && r.Method == http.MethodPut:
		h.setRecoveryModel(w, r)
	case path == "/usage" && r.Method == http.MethodGet:
		h.usage(w, r)
	case path == "/accounts/import" && r.Method == http.MethodPost:
		h.importAccounts(w, r)
	case path == "/accounts/export" && r.Method == http.MethodGet:
		h.exportAccounts(w, r)
	case path == "/accounts/tokens" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		h.accountTokens(w, r)
	case path == "/accounts/quota-refresh" && r.Method == http.MethodPost:
		h.refreshAllQuota(w, r)
	case path == "/client-config" && r.Method == http.MethodGet:
		h.clientConfig(w, r)
	case path == "/client-config/keys/generate" && r.Method == http.MethodPost:
		h.generateAPIKey(w, r)
	case path == "/client-config/keys" && r.Method == http.MethodDelete:
		h.deleteAPIKey(w, r)
	case path == "/sub-keys" || strings.HasPrefix(path, "/sub-keys/"):
		h.subKeyAction(w, r, strings.TrimPrefix(path, "/sub-keys"))
	case path == "/admin-password" && r.Method == http.MethodGet:
		h.adminPasswordStatus(w, r)
	case path == "/admin-password" && r.Method == http.MethodPost:
		h.setAdminPassword(w, r)
	case strings.HasPrefix(path, "/proxies"):
		h.proxyAction(w, r, path)
	case strings.HasPrefix(path, "/accounts/"):
		h.accountAction(w, r, strings.TrimPrefix(path, "/accounts/"))
	default:
		writeError(w, http.StatusNotFound, "admin endpoint not found")
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "JSON encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

// statusUpstreamFailed is used instead of 502/504 because Cloudflare replaces
// origin 502/504 bodies with its own HTML page, hiding the real error.
const statusUpstreamFailed = http.StatusFailedDependency

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message}})
}

func (h *Handler) decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, h.maxBodyBytes()))
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain exactly one JSON value")
	}
	return nil
}

func publicAccounts(accountPool *pool.Pool) []pool.PublicAccount {
	accounts := accountPool.List()
	proxyCounts := make(map[string]int)
	for _, account := range accounts {
		if account.Proxy != "" {
			proxyCounts[account.Proxy]++
		}
	}
	out := make([]pool.PublicAccount, 0, len(accounts))
	for _, account := range accounts {
		public := pool.Public(account, egress.Mask(account.Proxy))
		public.SharedProxy = account.Proxy != "" && proxyCounts[account.Proxy] > 1
		out = append(out, public)
	}
	return out
}

func (h *Handler) overview(w http.ResponseWriter, _ *http.Request) {
	callbackListening := false
	if h.CallbackListening != nil {
		callbackListening = h.CallbackListening()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pool":              h.Pool.Summary(),
		"stats":             h.Pool.GlobalStats(),
		"usageToday":        h.usageJournal().TodaySummary(),
		"accounts":          publicAccounts(h.Pool),
		"config":            h.configPublic(),
		"hostId":            h.Pool.HostID(),
		"recoveryModel":     h.Pool.RecoveryModel(),
		"recoveryEnabled":   h.Pool.RecoveryEnabled(),
		"callbackListening": callbackListening,
		"time":              time.Now().Format(time.RFC3339Nano),
	})
}

var recoveryModelID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)

func (h *Handler) setRecoveryModel(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Model *string `json:"model"`
	}
	if err := h.decodeBody(w, r, &input); err != nil || input.Model == nil {
		writeError(w, http.StatusBadRequest, "请提供探活模型 ID，空字符串表示自动选择")
		return
	}
	model := strings.TrimSpace(*input.Model)
	if model != "" && !recoveryModelID.MatchString(model) {
		writeError(w, http.StatusBadRequest, "探活模型 ID 格式不正确或超过 128 个字符")
		return
	}
	if err := h.Pool.SetRecoveryModel(model); err != nil {
		writeError(w, http.StatusInternalServerError, "探活模型保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"recoveryModel": model})
}

func (h *Handler) models(w http.ResponseWriter, r *http.Request) {
	if h.Gateway == nil {
		writeError(w, http.StatusServiceUnavailable, "gateway service unavailable")
		return
	}
	fresh := r.URL.Query().Get("fresh")
	body, err := h.Gateway.Models(r.Context(), fresh == "1" || fresh == "true")
	if err != nil {
		writeError(w, statusUpstreamFailed, adminDiagnostic(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *Handler) accounts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"accounts": publicAccounts(h.Pool)})
}

type oauthStartRequest struct {
	Label                string `json:"label"`
	Proxy                string `json:"proxy"`
	ProxyID              string `json:"proxyId"`
	AccountID            string `json:"accountId"`
	AllowIdentityReplace bool   `json:"allowIdentityReplace"`
}

func (h *Handler) oauthStart(w http.ResponseWriter, r *http.Request) {
	var input oauthStartRequest
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid OAuth start JSON: "+err.Error())
		return
	}
	resolvedProxy, ok := h.resolveProxyInput(w, input.Proxy, input.ProxyID)
	if !ok {
		return
	}

	var hostID, clientID string
	if input.AccountID != "" {
		if existing, found := h.Pool.Get(input.AccountID); found {
			if resolvedProxy == "" {
				resolvedProxy = existing.Proxy
			}
			if !input.AllowIdentityReplace {
				hostID = existing.HostID
				if existing.ClientID != "" && existing.ClientID != oauth.DynamicClientID {
					clientID = existing.ClientID
				}
			}
		}
	}
	if hostID == "" {
		generated, genErr := oauth.RandomHostID()
		if genErr != nil {
			writeError(w, http.StatusInternalServerError, genErr.Error())
			return
		}
		hostID = generated
	}
	session, authorizeURL, err := h.OAuth.StartWithOptions(oauth.StartOptions{
		Label:                input.Label,
		Proxy:                resolvedProxy,
		AccountID:            input.AccountID,
		HostID:               hostID,
		ClientID:             clientID,
		AllowIdentityReplace: input.AllowIdentityReplace,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	callbackListening := false
	if h.CallbackListening != nil {
		callbackListening = h.CallbackListening()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId":         session.ID,
		"authorizeUrl":      authorizeURL,
		"callbackListening": callbackListening,
		"redirectUri":       session.RedirectURI,
		"expiresAt":         session.ExpiresAt,
	})
}

func (h *Handler) oauthStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing session id")
		return
	}
	status, ok := h.OAuth.Status(id)
	if !ok {
		writeError(w, http.StatusNotFound, "OAuth session not found")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

type oauthCompleteRequest struct {
	SessionID   string `json:"sessionId"`
	CallbackURL string `json:"callbackUrl"`
}

func (h *Handler) oauthComplete(w http.ResponseWriter, r *http.Request) {
	var input oauthCompleteRequest
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid OAuth completion JSON: "+err.Error())
		return
	}
	status, err := h.OAuth.CompleteCallbackURL(r.Context(), input.SessionID, input.CallbackURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) accountAction(w http.ResponseWriter, r *http.Request, remainder string) {
	parts := strings.Split(strings.Trim(remainder, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "account endpoint not found")
		return
	}
	id, err := url.PathUnescape(parts[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodPatch:
			h.patchAccount(w, r, id)
		case http.MethodDelete:
			h.deleteAccount(w, r, id)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	if len(parts) != 2 || r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch parts[1] {
	case "enable":
		h.setAccountEnabled(w, id, true)
	case "disable":
		h.setAccountEnabled(w, id, false)
	case "quota":
		h.refreshOneQuota(w, r, id)
	case "test":
		h.testAccount(w, r, id)
	case "clear-cooldown":
		h.clearCooldown(w, id)
	default:
		writeError(w, http.StatusNotFound, "account action not found")
	}
}

func (h *Handler) clearCooldown(w http.ResponseWriter, id string) {
	if err := h.Pool.ClearCooldown(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "account not found")
		} else {
			writeError(w, http.StatusInternalServerError, "清除冷却失败")
		}
		return
	}
	account, _ := h.Pool.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"account": pool.Public(account, egress.Mask(account.Proxy))})
}

func (h *Handler) setAccountEnabled(w http.ResponseWriter, id string, enabled bool) {
	if err := h.Pool.SetEnabled(id, enabled); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	account, _ := h.Pool.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"account": pool.Public(account, egress.Mask(account.Proxy))})
}

func (h *Handler) deleteAccount(w http.ResponseWriter, _ *http.Request, id string) {
	if err := h.Pool.Remove(id); err != nil {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func decodeOptionalString(raw json.RawMessage) (*string, error) {
	if string(raw) == "null" {
		empty := ""
		return &empty, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	return &value, nil
}

func (h *Handler) patchAccount(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.Pool.Get(id); !ok {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	var fields map[string]json.RawMessage
	if err := h.decodeBody(w, r, &fields); err != nil {
		writeError(w, http.StatusBadRequest, "invalid account patch JSON: "+err.Error())
		return
	}
	var patch pool.PatchFields
	proxyIDValue := ""
	if raw, present := fields["proxyId"]; present {
		value, err := decodeOptionalString(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "proxyId must be a string")
			return
		}
		proxyIDValue = strings.TrimSpace(*value)
	}
	if raw, present := fields["label"]; present {
		value, err := decodeOptionalString(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "label must be a string")
			return
		}
		patch.Label = value
	}
	if raw, present := fields["proxy"]; present {
		value, err := decodeOptionalString(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "proxy must be a string")
			return
		}
		if strings.TrimSpace(*value) != "" && proxyIDValue != "" {
			writeError(w, http.StatusBadRequest, "proxy and proxyId are mutually exclusive")
			return
		}
		if egress.IsMaskedProxy(*value) {
			writeError(w, http.StatusBadRequest, "masked proxy display strings are not live credentials")
			return
		}
		if _, err := egress.Parse(*value); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		patch.Proxy = value
	} else if proxyIDValue != "" {
		if h.Proxies == nil {
			writeError(w, http.StatusBadRequest, "proxy pool is unavailable")
			return
		}
		entry, found, err := h.Proxies.Find(proxyIDValue)
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "proxy entry not found")
			return
		}
		proxy := entry.URL
		patch.Proxy = &proxy
	}
	newBinding := false
	var sessionEmail string
	if raw, present := fields["webSessionToken"]; present {
		value, err := decodeOptionalString(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "webSessionToken must be a string")
			return
		}
		if strings.TrimSpace(*value) == "" {
			empty := ""
			patch.WebSessionToken = &empty
			patch.WebAccountID = &empty
			patch.WebSessionCookie = &empty
		} else {
			parsed, err := quota.ParseWebTokenInput(*value)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			patch.WebSessionToken = &parsed.AccessToken
			patch.WebAccountID = &parsed.AccountID
			patch.WebSessionCookie = &parsed.SessionToken
			sessionEmail = parsed.Email
			newBinding = true
		}
	}
	for _, key := range []string{"webAccountId", "webAccountID", "web_account_id"} {
		if raw, present := fields[key]; present {
			value, err := decodeOptionalString(raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "webAccountId must be a string")
				return
			}
			patch.WebAccountID = value
		}
	}
	fetchQuota := false
	if raw, present := fields["fetchQuota"]; present {
		if err := json.Unmarshal(raw, &fetchQuota); err != nil {
			writeError(w, http.StatusBadRequest, "fetchQuota must be a boolean")
			return
		}
	}
	validateBinding := fetchQuota && newBinding
	if raw, present := fields["verifyWebCookie"]; present {
		var verify bool
		if err := json.Unmarshal(raw, &verify); err != nil {
			writeError(w, http.StatusBadRequest, "verifyWebCookie must be a boolean")
			return
		}
		if verify && validateBinding && *patch.WebSessionCookie != "" {
			// Exercise renewal even when the pasted session also has a valid access token.
			patch.WebSessionToken = new(string)
		}
	}
	var quotaErr error
	if validateBinding {
		quotaErr = h.refreshQuota(r.Context(), id, &patch, sessionEmail, true)
	} else if err := h.Pool.Patch(id, patch); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "account not found")
		} else {
			writeError(w, http.StatusInternalServerError, "保存账户失败")
		}
		return
	} else if fetchQuota {
		quotaErr = h.refreshQuotaForAccount(r.Context(), id)
	}
	account, ok := h.Pool.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	resp := map[string]any{"account": pool.Public(account, egress.Mask(account.Proxy))}
	if validateBinding {
		resp["webBindingSaved"] = quotaErr == nil
	}
	if quotaErr != nil {
		resp["quotaError"] = quotaErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) webTokenForAccount(account pool.AccountSnapshot) (quota.WebToken, error) {
	raw := strings.TrimSpace(account.WebSessionToken)
	if raw == "" && strings.TrimSpace(account.WebSessionCookie) == "" {
		return quota.WebToken{}, errors.New("未绑定 ChatGPT 网页额度凭据，请在管理台粘贴 ChatGPT 登录 Cookie")
	}
	if strings.HasPrefix(raw, "{") {
		return quota.ParseWebTokenInput(raw)
	}
	accountID := strings.TrimSpace(account.WebAccountID)
	if accountID == "" {
		accountID = strings.TrimSpace(account.ChatGPTAccountID)
	}
	token := quota.WebToken{AccessToken: raw, AccountID: accountID, Email: account.Email}
	return token, nil
}

func (h *Handler) refreshQuotaForAccount(ctx context.Context, id string) error {
	return h.refreshQuota(ctx, id, nil, "", true)
}

// CalibrateAccountQuota refreshes an account's web quota in response to an
// upstream 429 so guessed cooldown fallbacks converge to the real window reset.
func (h *Handler) CalibrateAccountQuota(ctx context.Context, id string) error {
	return h.refreshQuota(ctx, id, nil, "", false)
}

// A pending binding is private until usage succeeds. For an existing binding,
// persist rotated cookies immediately so a usage outage cannot lose a renewal.
func (h *Handler) refreshQuota(ctx context.Context, id string, binding *pool.PatchFields, sessionEmail string, manual bool) error {
	done := make(chan struct{})
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		active, exists := h.quotaRefreshes.LoadOrStore(id, done)
		if !exists {
			break
		}
		select {
		case <-active.(chan struct{}):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() {
		h.quotaRefreshes.Delete(id)
		close(done)
	}()

	account, ok := h.Pool.Get(id)
	if !ok {
		return os.ErrNotExist
	}
	version := account.WebTokenVersion
	if binding != nil {
		account = account.WithPatch(*binding)
	}
	checkEmail := func(email string) error {
		email = strings.TrimSpace(email)
		if binding != nil && account.Email != "" && email != "" && !strings.EqualFold(email, strings.TrimSpace(account.Email)) {
			return errors.New("网页会话与目标账号邮箱不同，请确认当前登录的账号")
		}
		return nil
	}
	if err := checkEmail(sessionEmail); err != nil {
		return err
	}
	renew := func() error {
		tok, err := h.Quota.RenewWebToken(ctx, account.WebSessionCookie, account.Proxy)
		if err != nil {
			return fmt.Errorf("网页 Token 自动续期失败：%w", err)
		}
		if err := checkEmail(tok.Email); err != nil {
			return err
		}
		if binding != nil {
			sessionEmail = tok.Email
			binding.WebSessionToken = &tok.AccessToken
			binding.WebSessionCookie = &tok.SessionToken
			if tok.AccountID != "" && account.WebAccountID == "" {
				binding.WebAccountID = &tok.AccountID
			}
			account = account.WithPatch(*binding)
			return nil
		}
		updated, err := h.Pool.UpdateWebTokenIfVersion(id, version, tok.AccessToken, tok.AccountID, tok.SessionToken)
		if err != nil {
			return fmt.Errorf("网页 Token 自动续期失败：%w", err)
		}
		account = updated
		return nil
	}
	canRenew := strings.TrimSpace(account.WebSessionCookie) != ""
	access := strings.TrimSpace(account.WebSessionToken)
	expiresAt := quota.TokenExpiry(access)
	if canRenew && (access == "" || (!expiresAt.IsZero() && !expiresAt.After(time.Now()))) {
		if err := renew(); err != nil {
			return err
		}
		canRenew = false
	}
	fetch := func() (quota.Snapshot, error) {
		token, err := h.webTokenForAccount(account)
		if err != nil {
			return quota.Snapshot{}, err
		}
		if binding != nil {
			token.Email = sessionEmail
		}
		return h.Quota.Fetch(ctx, token, account.Proxy)
	}
	snapshot, err := fetch()
	if canRenew && quota.IsUnauthorized(err) {
		if renewErr := renew(); renewErr != nil {
			return renewErr
		}
		snapshot, err = fetch()
	}
	if err != nil {
		return err
	}
	if binding != nil {
		if err := checkEmail(snapshot.Email); err != nil {
			return err
		}
		usageID, _ := snapshot.Raw["account_id"].(string)
		usageID = strings.TrimSpace(usageID)
		targetID := strings.TrimSpace(account.ChatGPTAccountID)
		if usageID != "" && targetID != "" && usageID != targetID {
			return errors.New("网页额度所属账号 ID 与目标账号不同，请确认当前登录的账号")
		}
		if account.WebSessionCookie == "" && account.Email != "" && strings.TrimSpace(snapshot.Email) == "" && (usageID == "" || targetID == "") {
			return errors.New("无法核对临时网页凭据所属账号，请粘贴含邮箱的完整会话 JSON 或登录 Cookie")
		}
		return h.Pool.PatchWithQuota(id, *binding, version, snapshot)
	}
	return h.Pool.CalibrateQuotaIfVersion(id, version, snapshot, manual)
}

func (h *Handler) refreshOneQuota(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.Pool.Get(id); !ok {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if err := h.refreshQuotaForAccount(r.Context(), id); err != nil {
		writeError(w, statusUpstreamFailed, err.Error())
		return
	}
	updated, _ := h.Pool.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"account": pool.Public(updated, egress.Mask(updated.Proxy))})
}

func (h *Handler) refreshAllQuota(w http.ResponseWriter, r *http.Request) {
	accounts := h.Pool.List()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	indexed := make([]map[string]any, len(accounts))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, account := range accounts {
		if account.WebSessionToken == "" && account.WebSessionCookie == "" {
			continue
		}
		entry := map[string]any{"accountId": account.ID}
		indexed[i] = entry
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := h.refreshQuotaForAccount(ctx, account.ID); err != nil {
				entry["ok"] = false
				entry["error"] = err.Error()
			} else {
				entry["ok"] = true
			}
		})
	}
	wg.Wait()
	results := make([]map[string]any, 0, len(accounts))
	refreshed := 0
	for _, entry := range indexed {
		if entry == nil {
			continue
		}
		if entry["ok"] == true {
			refreshed++
		}
		results = append(results, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"refreshed": refreshed, "results": results})
}

func adminDiagnostic(err error) string {
	var upstreamErr *upstream.Error
	if errors.As(err, &upstreamErr) {
		return upstreamErr.Diagnostic()
	}
	return err.Error()
}

func (h *Handler) testAccount(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.Pool.Get(id); !ok {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if err := h.Gateway.TestAccount(r.Context(), id); err != nil {
		writeError(w, statusUpstreamFailed, adminDiagnostic(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accountId": id})
}

func (h *Handler) importAccounts(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = r.Body.Close() }()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxBodyBytes()))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read import body: "+err.Error())
		return
	}
	result, err := h.Pool.ImportAccounts(body)
	if errors.Is(err, pool.ErrUseTokenImport) {
		h.importTokenData(w, body)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) exportAccounts(w http.ResponseWriter, r *http.Request) {
	query, ids, err := exportQueryIDs(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid export query")
		return
	}
	full := query.Get("full") == "true" || query.Get("full") == "1"
	if full && h.adminPassword() == "" {
		writeError(w, http.StatusForbidden, "full credential backup export requires a configured admin password")
		return
	}
	body, err := h.Pool.Export(full, ids...)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "account not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filename := "pi-codex-accounts-sanitized.json"
	if len(ids) == 1 {
		slug := safeExportSlug(ids[0])
		if full {
			filename = "pi-codex-account-" + slug + "-full.json"
		} else {
			filename = "pi-codex-account-" + slug + "-sanitized.json"
		}
	} else if full {
		filename = "pi-codex-accounts-full-backup.json"
	}
	writeJSONAttachment(w, filename, body)
}

func writeJSONAttachment(w http.ResponseWriter, filename string, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
