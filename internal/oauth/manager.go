package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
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

// Completion is passed to OnComplete after a successful code exchange.
type Completion struct {
	SessionID            string
	Label                string
	AccountID            string
	Proxy                string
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
	now := m.now()
	allowReplace := len(allowIdentityReplace) > 0 && allowIdentityReplace[0]
	session := &Session{
		ID:                   id,
		Label:                strings.TrimSpace(label),
		Proxy:                strings.TrimSpace(proxy),
		AccountID:            strings.TrimSpace(accountID),
		AllowIdentityReplace: allowReplace,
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
	values.Set("client_id", DynamicClientID)
	values.Set("agent_name_hint", m.agentHint)
	values.Set("ext_agent_host_id", m.hostID)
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
	copy := *session
	m.mu.Unlock()
	return &copy, authorize, nil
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

func (m *Manager) validateCallbackLocation(parsed *url.URL) error {
	expected, err := url.Parse(m.redirectURI)
	if err != nil || expected.Scheme == "" || expected.Host == "" {
		return errors.New("oauth: configured redirect URI is malformed")
	}
	if !strings.EqualFold(parsed.Scheme, expected.Scheme) || !strings.EqualFold(parsed.Host, expected.Host) || parsed.Path != expected.Path {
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
	issuedClientID := query.Get("client_id")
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
	result := SessionSnapshot{}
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
		if !strings.EqualFold(r.Host, base.Host) {
			http.Error(w, "callback host is invalid", http.StatusBadRequest)
			return
		}
		base.RawQuery = r.URL.RawQuery
		_, completeErr := m.CompleteCallbackURL(r.Context(), "", base.String())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if completeErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>pi-codex sign-in failed</title><body style="font-family:system-ui;margin:3rem"><h1>Sign-in could not be completed</h1><p>Return to the pi-codex admin dashboard for details. You can also paste the full redirect URL there.</p></body>`))
			return
		}
		_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>pi-codex sign-in complete</title><body style="font-family:system-ui;margin:3rem"><h1>Sign-in complete</h1><p>You can close this tab and return to the pi-codex admin dashboard.</p></body>`))
	})
	return mux
}
