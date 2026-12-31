package oauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	SessionStatusPending    = "pending"
	SessionStatusExchanging = "exchanging"
	SessionStatusCompleted  = "completed"
	SessionStatusFailed     = "failed"

	maxTerminalOAuthSessions = 128
	terminalSessionRetention = 24 * time.Hour
)

// Session tracks one pending or finished OAuth sign-in attempt. Verifier and
// State are internal secrets and must never be serialized by admin endpoints.
type Session struct {
	ID                   string
	Label                string
	Proxy                string
	AccountID            string
	HostID               string
	ClientID             string
	AllowIdentityReplace bool
	State                string
	Nonce                string
	Verifier             string
	RedirectURI          string
	Status               string
	Error                string
	CreatedAt            time.Time
	ExpiresAt            time.Time
	CompletedAt          time.Time
	consumed             bool
}

// StartOptions configures one OAuth sign-in session. Leaving HostID empty
// generates a unique per-account ext_agent_host_id unless ManagerConfig.HostID
// is explicitly pinned; setting ClientID reuses an existing oaiapp_ client on
// reconnect instead of repeating dynamic_agent_client registration.
type StartOptions struct {
	Label                string
	Proxy                string
	AccountID            string
	HostID               string
	ClientID             string
	AllowIdentityReplace bool
}

// Completion is passed to OnComplete after a successful code exchange.
type Completion struct {
	SessionID            string
	Label                string
	AccountID            string
	Proxy                string
	HostID               string
	AllowIdentityReplace bool
	ClientID             string
	Token                TokenSet
}

// SessionSnapshot is safe for admin API display.
type SessionSnapshot struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	AccountID   string    `json:"accountId,omitempty"`
	Error       string    `json:"error,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	CompletedAt time.Time `json:"completedAt,omitempty"`
}

// Manager owns pending OAuth sessions. All session state transitions are
// serialized by mu; network exchanges happen outside the lock.
type Manager struct {
	mu           sync.Mutex
	sessions     map[string]*Session
	authorizeURL string
	resource     string
	redirectURI  string
	agentHint    string
	hostID       string
	adminURL     string
	tokens       TokenClient
	now          func() time.Time

	// OnComplete persists or reconciles the newly authorized account. It is
	// deliberately injectable so oauth does not depend on the pool package.
	OnComplete func(ctx context.Context, completion Completion) (accountID string, err error)
}

// ManagerConfig configures a Manager.
type ManagerConfig struct {
	AuthorizeURL string
	Resource     string
	RedirectURI  string
	AgentName    string
	HostID       string
	AdminURL     string
	Tokens       TokenClient
	Now          func() time.Time
}

// NewManager constructs a Manager.
func NewManager(cfg ManagerConfig) *Manager {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Manager{
		sessions:     make(map[string]*Session),
		authorizeURL: cfg.AuthorizeURL,
		resource:     cfg.Resource,
		redirectURI:  cfg.RedirectURI,
		agentHint:    cfg.AgentName,
		hostID:       normalizeHostID(cfg.HostID),
		adminURL:     strings.TrimSpace(cfg.AdminURL),
		tokens:       cfg.Tokens,
		now:          now,
	}
}

func normalizeHostID(hostID string) string {
	hostID = strings.TrimSpace(hostID)
	if hostID == "" || strings.HasPrefix(hostID, "urn:uuid:") {
		return hostID
	}
	return "urn:uuid:" + strings.ToLower(hostID)
}

// RedirectURIForAddr converts a loopback listener address to the callback URL.
func RedirectURIForAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/") + "/auth/callback"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	return "http://" + addr + "/auth/callback"
}

// Start creates a new pending session and its PKCE authorize URL.
func (m *Manager) Start(label, proxy, accountID string, allowIdentityReplace ...bool) (*Session, string, error) {
	return m.StartWithOptions(StartOptions{
		Label:                label,
		Proxy:                proxy,
		AccountID:            accountID,
		AllowIdentityReplace: len(allowIdentityReplace) > 0 && allowIdentityReplace[0],
	})
}

// StartWithOptions creates a new pending session with explicit per-account host
// and client-ID overrides.
func (m *Manager) StartWithOptions(opts StartOptions) (*Session, string, error) {
	if strings.TrimSpace(m.authorizeURL) == "" || strings.TrimSpace(m.redirectURI) == "" || strings.TrimSpace(m.resource) == "" {
		return nil, "", errors.New("oauth: authorize URL, redirect URI, and resource must be configured")
	}
	if err := validateRedirectURI(m.redirectURI); err != nil {
		return nil, "", err
	}
	verifier, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	state, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	nonce, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	id, err := randomToken(16)
	if err != nil {
		return nil, "", err
	}
	hostID := normalizeHostID(cmp.Or(strings.TrimSpace(opts.HostID), m.hostID))
	if hostID == "" {
		generated, genErr := RandomHostID()
		if genErr != nil {
			return nil, "", genErr
		}
		hostID = normalizeHostID(generated)
	}
	reusedClientID := strings.TrimSpace(opts.ClientID)
	if reusedClientID == DynamicClientID {
		reusedClientID = ""
	}
	clientID := cmp.Or(reusedClientID, DynamicClientID)
	rawHostID, _ := strings.CutPrefix(hostID, "urn:uuid:")
	now := m.now()
	session := &Session{
		ID:                   id,
		Label:                strings.TrimSpace(opts.Label),
		Proxy:                strings.TrimSpace(opts.Proxy),
		AccountID:            strings.TrimSpace(opts.AccountID),
		HostID:               rawHostID,
		ClientID:             reusedClientID,
		AllowIdentityReplace: opts.AllowIdentityReplace,
		State:                state,
		Nonce:                nonce,
		Verifier:             verifier,
		RedirectURI:          m.redirectURI,
		Status:               SessionStatusPending,
		CreatedAt:            now,
		ExpiresAt:            now.Add(10 * time.Minute),
	}
	challengeBytes := sha256.Sum256([]byte(verifier))
	values := url.Values{}
	values.Set("client_id", clientID)
	values.Set("agent_name_hint", m.agentHint)
	values.Set("ext_agent_host_id", hostID)
	values.Set("response_type", "code")
	values.Set("redirect_uri", m.redirectURI)
	values.Set("resource", m.resource)
	values.Set("scope", Scope)
	values.Set("state", state)
	values.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challengeBytes[:]))
	values.Set("code_challenge_method", "S256")
	values.Set("nonce", nonce)
	authorize := m.authorizeURL
	separator := "?"
	if strings.Contains(authorize, "?") {
		separator = "&"
	}
	authorize += separator + values.Encode()

	m.mu.Lock()
	m.expireLocked(now)
	m.sessions[session.ID] = session
	copied := *session
	m.mu.Unlock()
	return &copied, authorize, nil
}

func validateRedirectURI(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path == "" {
		return errors.New("oauth: redirect URI is malformed")
	}
	return nil
}

// Status returns a safe snapshot for a session ID.
func (m *Manager) Status(id string) (SessionSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(m.now())
	session, ok := m.sessions[id]
	if !ok {
		return SessionSnapshot{}, false
	}
	return snapshot(session), true
}

func snapshot(s *Session) SessionSnapshot {
	return SessionSnapshot{
		ID:          s.ID,
		Status:      s.Status,
		AccountID:   s.AccountID,
		Error:       s.Error,
		CreatedAt:   s.CreatedAt,
		ExpiresAt:   s.ExpiresAt,
		CompletedAt: s.CompletedAt,
	}
}

func (s *Session) retireSecrets() {
	s.State = ""
	s.Verifier = ""
	s.Nonce = ""
}

func (m *Manager) expireLocked(now time.Time) {
	for _, session := range m.sessions {
		if session.Status == SessionStatusPending && now.After(session.ExpiresAt) {
			session.consumed = true
			session.Status = SessionStatusFailed
			session.Error = "OAuth session expired"
			session.CompletedAt = now
			session.retireSecrets()
		}
	}
	m.pruneTerminalLocked(now)
}

func (m *Manager) pruneTerminalLocked(now time.Time) {
	type terminal struct {
		id string
		at time.Time
	}
	terminals := make([]terminal, 0)
	for id, session := range m.sessions {
		if session.Status != SessionStatusCompleted && session.Status != SessionStatusFailed {
			continue
		}
		at := session.CompletedAt
		if at.IsZero() {
			at = session.ExpiresAt
		}
		if at.IsZero() {
			at = session.CreatedAt
		}
		terminals = append(terminals, terminal{id: id, at: at})
	}
	sort.Slice(terminals, func(i, j int) bool {
		if terminals[i].at.Equal(terminals[j].at) {
			return terminals[i].id < terminals[j].id
		}
		return terminals[i].at.Before(terminals[j].at)
	})
	remaining := len(terminals)
	for _, item := range terminals {
		if remaining <= maxTerminalOAuthSessions {
			break
		}
		delete(m.sessions, item.id)
		remaining--
	}
	for _, item := range terminals {
		if _, ok := m.sessions[item.id]; !ok {
			continue
		}
		if now.Sub(item.at) > terminalSessionRetention {
			delete(m.sessions, item.id)
		}
	}
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func sameLoopbackAuthority(actualHost, expectedHost string) bool {
	if strings.EqualFold(actualHost, expectedHost) {
		return true
	}
	aHost, aPort, aErr := net.SplitHostPort(actualHost)
	eHost, ePort, eErr := net.SplitHostPort(expectedHost)
	if aErr != nil || eErr != nil {
		return false
	}
	return aPort == ePort && isLoopbackHostname(aHost) && isLoopbackHostname(eHost)
}

func (m *Manager) validateCallbackLocation(parsed *url.URL) error {
	expected, err := url.Parse(m.redirectURI)
	if err != nil || expected.Scheme == "" || expected.Host == "" {
		return errors.New("oauth: configured redirect URI is malformed")
	}
	if !strings.EqualFold(parsed.Scheme, expected.Scheme) || !sameLoopbackAuthority(parsed.Host, expected.Host) || parsed.Path != expected.Path {
		return fmt.Errorf("oauth: callback URL must start with %s", m.redirectURI)
	}
	return nil
}

// CompleteCallbackURL validates and consumes a callback URL exactly once,
// exchanges its authorization code, and invokes OnComplete.
func (m *Manager) CompleteCallbackURL(ctx context.Context, sessionID, rawCallback string) (SessionSnapshot, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawCallback))
	if err != nil {
		return SessionSnapshot{}, fmt.Errorf("oauth: callback URL is malformed: %w", err)
	}
	if err := m.validateCallbackLocation(parsed); err != nil {
		return SessionSnapshot{}, err
	}
	query := parsed.Query()
	state := query.Get("state")
	if state == "" {
		return SessionSnapshot{}, errors.New("oauth: callback requires non-empty state")
	}

	m.mu.Lock()
	m.expireLocked(m.now())
	target := m.findByStateConstantTimeLocked(state)
	if target == nil {
		m.mu.Unlock()
		return SessionSnapshot{}, errors.New("oauth: no pending session matches callback state")
	}
	if sessionID != "" && target.ID != sessionID {
		m.mu.Unlock()
		return SessionSnapshot{}, errors.New("oauth: callback state does not belong to the supplied session ID")
	}
	if target.consumed || target.Status != SessionStatusPending {
		id := target.ID
		m.mu.Unlock()
		return SessionSnapshot{}, fmt.Errorf("oauth: session %s has already been consumed", id)
	}

	if callbackError := query.Get("error"); callbackError != "" {
		code := safeOAuthErrorCode(callbackError)
		if code == "" {
			code = "authorization_error"
		}
		target.consumed = true
		target.Status = SessionStatusFailed
		target.Error = "OAuth callback returned " + code
		target.CompletedAt = m.now()
		target.retireSecrets()
		m.mu.Unlock()
		return SessionSnapshot{}, fmt.Errorf("oauth: callback returned error: %s", code)
	}

	code := query.Get("code")
	issuedClientID := cmp.Or(query.Get("client_id"), target.ClientID)
	if code == "" || issuedClientID == "" {
		m.mu.Unlock()
		return SessionSnapshot{}, errors.New("oauth: callback requires non-empty code and client_id")
	}
	target.consumed = true
	target.Status = SessionStatusExchanging
	verifier := target.Verifier
	redirectURI := target.RedirectURI
	proxy := target.Proxy
	completion := Completion{
		SessionID:            target.ID,
		Label:                target.Label,
		AccountID:            target.AccountID,
		Proxy:                target.Proxy,
		HostID:               target.HostID,
		AllowIdentityReplace: target.AllowIdentityReplace,
		ClientID:             issuedClientID,
	}
	m.mu.Unlock()

	if m.tokens == nil {
		m.finishFailure(completion.SessionID, "OAuth token client is not configured")
		return SessionSnapshot{}, errors.New("oauth: token client is not configured")
	}
	token, err := m.tokens.Exchange(ctx, ExchangeRequest{
		ClientID:    issuedClientID,
		Code:        code,
		Verifier:    verifier,
		RedirectURI: redirectURI,
		Resource:    m.resource,
		Proxy:       proxy,
	})
	if err != nil {
		m.finishFailure(completion.SessionID, err.Error())
		return SessionSnapshot{}, errors.New("oauth: token exchange failed")
	}
	completion.Token = token
	accountID := completion.AccountID
	if m.OnComplete != nil {
		accountID, err = m.OnComplete(ctx, completion)
		if err != nil {
			m.finishFailure(completion.SessionID, err.Error())
			return SessionSnapshot{}, errors.New("oauth: account completion failed")
		}
	}
	m.mu.Lock()
	session, ok := m.sessions[completion.SessionID]
	if ok {
		session.Status = SessionStatusCompleted
		session.Error = ""
		session.AccountID = accountID
		session.CompletedAt = m.now()
		session.retireSecrets()
	}
	var result SessionSnapshot
	if ok {
		result = snapshot(session)
	}
	m.pruneTerminalLocked(m.now())
	m.mu.Unlock()
	if !ok {
		return SessionSnapshot{}, errors.New("oauth: session disappeared before completion")
	}
	return result, nil
}

// findByStateConstantTimeLocked compares fixed-size digests for every active
// session rather than doing an early-exit string comparison or map lookup by
// the attacker-controlled state value.
func (m *Manager) findByStateConstantTimeLocked(state string) *Session {
	digest := sha256.Sum256([]byte(state))
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var matched *Session
	for _, id := range ids {
		session := m.sessions[id]
		if session.Status != SessionStatusPending || session.consumed || session.State == "" {
			continue
		}
		candidate := sha256.Sum256([]byte(session.State))
		if subtle.ConstantTimeCompare(candidate[:], digest[:]) == 1 && matched == nil {
			matched = session
		}
	}
	return matched
}

var (
	jwtLikeSecretPattern    = regexp.MustCompile(`[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	bearerSecretPattern     = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	longOpaqueSecretPattern = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)
)

func sanitizeOAuthDiagnostic(message string, secrets ...string) string {
	message = strings.TrimSpace(message)
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	message = jwtLikeSecretPattern.ReplaceAllString(message, "[redacted]")
	message = bearerSecretPattern.ReplaceAllString(message, "Bearer [redacted]")
	message = longOpaqueSecretPattern.ReplaceAllString(message, "[redacted]")
	var clean strings.Builder
	for _, r := range message {
		if r == '\n' || r == '\r' || r == '\t' || r >= 0x20 {
			clean.WriteRune(r)
		}
	}
	message = strings.TrimSpace(clean.String())
	if len(message) > 240 {
		message = message[:240]
	}
	if message == "" {
		message = "OAuth operation failed"
	}
	return message
}

func (m *Manager) finishFailure(sessionID, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session, ok := m.sessions[sessionID]; ok {
		session.Status = SessionStatusFailed
		session.Error = sanitizeOAuthDiagnostic(message, session.State, session.Verifier, session.Nonce)
		session.CompletedAt = m.now()
		session.retireSecrets()
		m.pruneTerminalLocked(m.now())
	}
}

// CallbackHandler returns an HTTP handler for the loopback redirect listener.
func (m *Manager) CallbackHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		base, err := url.Parse(m.redirectURI)
		if err != nil {
			http.Error(w, "callback base URL is invalid", http.StatusInternalServerError)
			return
		}
		if !sameLoopbackAuthority(r.Host, base.Host) {
			http.Error(w, "callback host is invalid", http.StatusBadRequest)
			return
		}
		callbackURL := *base
		callbackURL.Host = r.Host
		callbackURL.RawQuery = r.URL.RawQuery
		snap, completeErr := m.CompleteCallbackURL(r.Context(), "", callbackURL.String())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		returnBase := m.adminURL
		if returnBase == "" {
			returnBase = "http://127.0.0.1:8787/admin/"
		}
		if completeErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(renderLaunchPage(
				"认证未完成",
				"SIWC 授权未能完成，请返回 pi-codex 控制台查看详情，或在弹窗中粘贴完整回调 URL 重试。",
				false,
				returnBase+"#accounts",
				"",
			)))
			return
		}
		returnURL := returnBase + "#accounts"
		if snap.AccountID != "" {
			returnURL = returnBase + "#bind-web=" + url.QueryEscape(snap.AccountID)
		}
		_, _ = w.Write([]byte(renderLaunchPage(
			"官方 SIWC 登录完成",
			"账号已添加。返回控制台绑定 ChatGPT 登录 Cookie，即可查询 5 小时和 7 天网页额度。",
			true,
			returnURL,
			"https://chatgpt.com/api/auth/session",
		)))
	})
	return mux
}

func renderLaunchPage(title, message string, success bool, returnURL, sessionURL string) string {
	toneClass := "err"
	stateLabel := "认证未完成"
	if success {
		toneClass = "ok"
		stateLabel = "认证成功"
	}
	extraActions := ""
	if success && sessionURL != "" {
		extraActions = `<a class="btn ghost" href="` + html.EscapeString(sessionURL) + `" target="_blank" rel="noreferrer">打开备用会话 JSON ↗</a>`
	}
	usageHint := ""
	if success {
		usageHint = `<div class="tip">在已登录的 <a href="https://chatgpt.com/settings/usage?tab=overview" target="_blank" rel="noreferrer">ChatGPT 用量页</a>打开开发者工具，从「Application → Cookies」复制 <code>__Secure-next-auth.session-token</code> 的值，再回控制台粘贴。</div>`
	}
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>pi-codex · OAuth</title>
<style>
:root{
  --canvas:#F5F2EB;
  --surface:#FCFBF8;
  --surface-2:#F3EFE6;
  --border:rgba(32,28,24,.12);
  --border-strong:rgba(32,28,24,.24);
  --fg:#1D1A17;
  --fg-2:#575049;
  --fg-3:#8C8378;
  --accent:#1D1A17;
  --accent-fg:#FCFBF8;
  --ok:#1E7A56;
  --ok-bg:rgba(30,122,86,.10);
  --err:#B83A3A;
  --err-bg:rgba(184,58,58,.10);
  --serif:Georgia,"Iowan Old Style","Palatino Linotype",Palatino,"Songti SC","Noto Serif SC",serif;
  --sans:system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
}
@media (prefers-color-scheme: dark){
  :root{
    --canvas:#141311;
    --surface:#1E1D1A;
    --surface-2:#262420;
    --border:rgba(242,236,225,.10);
    --border-strong:rgba(242,236,225,.22);
    --fg:#EFECE5;
    --fg-2:#C4BCB0;
    --fg-3:#8A8277;
    --accent:#EAE3D5;
    --accent-fg:#161513;
    --ok:#4DC492;
    --ok-bg:rgba(77,196,146,.14);
    --err:#E66C6C;
    --err-bg:rgba(230,108,108,.14);
  }
}
*{box-sizing:border-box}
body{
  margin:0;min-height:100dvh;display:grid;place-items:center;padding:24px;
  font-family:var(--sans);font-size:14px;line-height:1.6;
  color:var(--fg);background:var(--canvas);-webkit-font-smoothing:antialiased;
}
.card{
  width:min(520px,100%);padding:28px 30px;
  background:var(--surface);border:1px solid var(--border);border-radius:6px;
  box-shadow:0 8px 30px rgba(0,0,0,.06);
}
.head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-family:var(--serif);font-size:15px}
.logo{
  width:28px;height:28px;border-radius:5px;border:1px solid var(--border-strong);
  display:grid;place-items:center;
}
.badge{
  display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;
  font-size:11px;font-weight:500;
}
.badge.ok{background:var(--ok-bg);color:var(--ok)}
.badge.err{background:var(--err-bg);color:var(--err)}
.dot{width:6px;height:6px;border-radius:999px;background:currentColor}
h1{margin:0 0 10px;font-family:var(--serif);font-weight:400;font-size:24px;letter-spacing:-.02em}
p{margin:0 0 18px;color:var(--fg-2);font-size:13px;word-break:break-word}
.actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
a.btn{
  display:inline-flex;align-items:center;justify-content:center;
  padding:8px 16px;border-radius:4px;text-decoration:none;font-size:13px;font-weight:500;
  background:var(--accent);color:var(--accent-fg);border:1px solid var(--accent);transition:opacity 150ms ease;
}
a.btn:hover{opacity:.88}
a.btn.ghost{background:transparent;color:var(--fg);border-color:var(--border-strong)}
.tip{
  margin-top:16px;padding:10px 12px;border-radius:4px;
  background:var(--surface-2);border:1px solid var(--border);
  font-size:12px;color:var(--fg-2);line-height:1.55;
}
.tip code{font-family:var(--mono);font-size:11.5px;color:var(--fg)}
.tip a{color:var(--fg);text-decoration:underline;text-underline-offset:2px}
.foot{margin-top:18px;padding-top:14px;border-top:1px solid var(--border);font-family:var(--mono);font-size:11px;color:var(--fg-3)}
</style>
</head>
<body>
<div class="card">
  <div class="head">
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="15" height="15" viewBox="0 0 256 256" fill="none" stroke="currentColor" stroke-width="22" stroke-linecap="round" stroke-linejoin="round"><path d="M52 72h152"/><path d="M96 72v112"/><path d="M164 72v84c0 16 10 28 24 28"/></svg>
      </div>
      <span>pi-codex</span>
    </div>
    <span class="badge ` + toneClass + `"><span class="dot"></span>` + stateLabel + `</span>
  </div>
  <h1>` + html.EscapeString(title) + `</h1>
  <p>` + html.EscapeString(message) + `</p>
  <div class="actions">
    <a class="btn" href="` + html.EscapeString(returnURL) + `">返回控制台</a>
    ` + extraActions + `
  </div>
  ` + usageHint + `
  <div class="foot">siwc_direct · OAuth Callback</div>
</div>
</body>
</html>`
}
