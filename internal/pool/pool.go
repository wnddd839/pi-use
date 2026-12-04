// Package pool owns the durable ChatGPT account pool, account selection,
// per-account token-refresh serialization, session affinity, cooldowns, and
// sanitized account views.
package pool

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/atomicwrite"
	"pi-codex/internal/egress"
	"pi-codex/internal/oauth"
	"pi-codex/internal/quota"
)

const stateVersion = 1

// Stats are operational counters. They are safe to expose because they never
// contain credential material; LastError is truncated before storage.
type Stats struct {
	Requests          int64     `json:"requests"`
	Successes         int64     `json:"successes"`
	Failures          int64     `json:"failures"`
	AuthFailures      int64     `json:"authFailures"`
	QuotaFailures     int64     `json:"quotaFailures"`
	TransientFailures int64     `json:"transientFailures"`
	ClientFailures    int64     `json:"clientFailures"`
	InputTokens       int64     `json:"inputTokens"`
	OutputTokens      int64     `json:"outputTokens"`
	LastStatus        int       `json:"lastStatus,omitempty"`
	LastError         string    `json:"lastError,omitempty"`
	LastLatencyMS     int64     `json:"lastLatencyMs,omitempty"`
	LastUsedAt        time.Time `json:"lastUsedAt,omitempty"`
}

// Account is the persisted credential and metadata record. Secret fields are
// never emitted by PublicAccount.
type Account struct {
	ID               string          `json:"id"`
	Label            string          `json:"label"`
	Email            string          `json:"email,omitempty"`
	Subject          string          `json:"sub,omitempty"`
	Name             string          `json:"name,omitempty"`
	ChatGPTAccountID string          `json:"chatgptAccountId,omitempty"`
	ClientID         string          `json:"clientId,omitempty"`
	AccessToken      string          `json:"accessToken,omitempty"`
	RefreshToken     string          `json:"refreshToken,omitempty"`
	IDToken          string          `json:"idToken,omitempty"`
	Scope            string          `json:"scope,omitempty"`
	TokenExpiresAt   time.Time       `json:"tokenExpiresAt,omitempty"`
	TokenVersion     int64           `json:"tokenVersion,omitempty"`
	Proxy            string          `json:"proxy,omitempty"`
	WebSessionToken  string          `json:"webSessionToken,omitempty"`
	WebAccountID     string          `json:"webAccountId,omitempty"`
	Enabled          bool            `json:"enabled"`
	CreatedAt        time.Time       `json:"createdAt"`
	UpdatedAt        time.Time       `json:"updatedAt"`
	LastUsedAt       time.Time       `json:"lastUsedAt,omitempty"`
	CooldownUntil    time.Time       `json:"cooldownUntil,omitempty"`
	CooldownSource   string          `json:"cooldownSource,omitempty"`
	CooldownReason   string          `json:"cooldownReason,omitempty"`
	Quota            *quota.Snapshot `json:"quota,omitempty"`
	Stats            Stats           `json:"stats"`
}

// AccountSnapshot is a deep copy safe to use without holding pool locks.
type AccountSnapshot struct {
	Account
}

// SessionPin is in-memory session affinity state.
type SessionPin struct {
	AccountID string
	ExpiresAt time.Time
}

type stateFile struct {
	Version  int       `json:"version"`
	HostID   string    `json:"hostId"`
	Accounts []Account `json:"accounts"`
}

// Pool is safe for concurrent use.
type Pool struct {
	mu          sync.RWMutex
	path        string
	hostID      string
	accounts    map[string]*Account
	sessionTTL  time.Duration
	sessions    map[string]SessionPin
	refreshMu   sync.Mutex
	refreshLock map[string]*sync.Mutex
	now         func() time.Time
}

// Open loads or initializes the state file. Missing parent directories are
// created private to the user.
func Open(path string) (*Pool, error) {
	return OpenWithClock(path, 24*time.Hour, time.Now)
}

// OpenWithClock is Open with injectable time for tests.
func OpenWithClock(path string, sessionTTL time.Duration, now func() time.Time) (*Pool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pool: state path is empty")
	}
	if now == nil {
		now = time.Now
	}
	if sessionTTL <= 0 {
		sessionTTL = 24 * time.Hour
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	p := &Pool{
		path:        path,
		accounts:    make(map[string]*Account),
		sessionTTL:  sessionTTL,
		sessions:    make(map[string]SessionPin),
		refreshLock: make(map[string]*sync.Mutex),
		now:         now,
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		hostID, err := randomUUID()
		if err != nil {
			return nil, err
		}
		p.hostID = hostID
		p.mu.Lock()
		err = p.saveLocked()
		p.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	var state stateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("pool: state file is invalid JSON: %w", err)
	}
	p.hostID = strings.ToLower(strings.TrimPrefix(state.HostID, "urn:uuid:"))
	if p.hostID == "" {
		p.hostID, err = randomUUID()
		if err != nil {
			return nil, err
		}
	}
	for i := range state.Accounts {
		account := state.Accounts[i]
		if account.ID == "" {
			account.ID, err = randomID("acct")
			if err != nil {
				return nil, err
			}
		}
		copy := account
		p.accounts[account.ID] = &copy
	}
	if state.Version == 0 || len(state.Accounts) != len(p.accounts) {
		p.mu.Lock()
		_ = p.saveLocked()
		p.mu.Unlock()
	}
	return p, nil
}

func randomUUID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	hexText := hex.EncodeToString(buf)
	return strings.ToLower(hexText[0:8] + "-" + hexText[8:12] + "-" + hexText[12:16] + "-" + hexText[16:20] + "-" + hexText[20:32]), nil
}

func randomID(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// HostID returns the persistent lowercase UUID. OAuth adds the urn:uuid prefix.
func (p *Pool) HostID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.hostID
}

// Path returns the state file path.
func (p *Pool) Path() string { return p.path }

func cloneQuota(input *quota.Snapshot) *quota.Snapshot {
	if input == nil {
		return nil
	}
	copy := *input
	if input.PrimaryWindow != nil {
		window := *input.PrimaryWindow
		copy.PrimaryWindow = &window
	}
	if input.SecondaryWindow != nil {
		window := *input.SecondaryWindow
		copy.SecondaryWindow = &window
	}
	copy.AdditionalRateLimits = make([]quota.AdditionalRateLimit, len(input.AdditionalRateLimits))
	for i, item := range input.AdditionalRateLimits {
		copy.AdditionalRateLimits[i] = item
		if item.PrimaryWindow != nil {
			window := *item.PrimaryWindow
			copy.AdditionalRateLimits[i].PrimaryWindow = &window
		}
		if item.SecondaryWindow != nil {
			window := *item.SecondaryWindow
			copy.AdditionalRateLimits[i].SecondaryWindow = &window
		}
	}
	copy.Raw = nil
	return &copy
}

func copyAccount(account *Account) AccountSnapshot {
	copy := *account
	copy.Quota = cloneQuota(account.Quota)
	return AccountSnapshot{Account: copy}
}

func (p *Pool) saveLocked() error {
	accounts := make([]Account, 0, len(p.accounts))
	for _, account := range p.accounts {
		copy := *account
		copy.Quota = cloneQuota(account.Quota)
		accounts = append(accounts, copy)
	}
	sort.Slice(accounts, func(i, j int) bool {
		if accounts[i].CreatedAt.Equal(accounts[j].CreatedAt) {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].CreatedAt.Before(accounts[j].CreatedAt)
	})
	state := stateFile{Version: stateVersion, HostID: p.hostID, Accounts: accounts}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicwrite.Write(p.path, data, 0o600)
}

// UpsertOAuth persists a newly completed OAuth account, deduplicating by the
// reconnect account ID, OpenAI subject, ChatGPT account ID, then email.
func (p *Pool) UpsertOAuth(completion oauth.Completion) (string, error) {
	if completion.Token.AccessToken == "" || completion.Token.RefreshToken == "" {
		return "", errors.New("pool: OAuth completion is missing access or refresh token")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var target *Account
	if completion.AccountID != "" {
		target = p.accounts[completion.AccountID]
	}
	if target == nil && completion.Token.Subject != "" {
		for _, account := range p.accounts {
			if account.Subject != "" && account.Subject == completion.Token.Subject {
				target = account
				break
			}
		}
	}
	if target == nil && completion.Token.ChatGPTAccountID != "" {
		for _, account := range p.accounts {
			if account.ChatGPTAccountID != "" && account.ChatGPTAccountID == completion.Token.ChatGPTAccountID {
				target = account
				break
			}
		}
	}
	if target == nil && completion.Token.Email != "" {
		email := strings.ToLower(completion.Token.Email)
		for _, account := range p.accounts {
			if account.Email != "" && strings.ToLower(account.Email) == email {
				target = account
				break
			}
		}
	}
	now := p.now()
	if target == nil {
		id, err := randomID("acct")
		if err != nil {
			return "", err
		}
		target = &Account{ID: id, Enabled: true, CreatedAt: now}
		p.accounts[id] = target
	}
	if completion.Label != "" {
		target.Label = completion.Label
	} else if target.Label == "" {
		target.Label = completion.Token.Email
		if target.Label == "" {
			target.Label = completion.Token.Name
		}
	}
	target.Email = completion.Token.Email
	target.Subject = completion.Token.Subject
	target.Name = completion.Token.Name
	target.ChatGPTAccountID = completion.Token.ChatGPTAccountID
	target.ClientID = completion.ClientID
	target.AccessToken = completion.Token.AccessToken
	target.RefreshToken = completion.Token.RefreshToken
	target.IDToken = completion.Token.IDToken
	if completion.Token.Scope != "" {
		target.Scope = completion.Token.Scope
	}
	target.TokenExpiresAt = completion.Token.ExpiresAt
	target.TokenVersion++
	if completion.Proxy != "" {
		target.Proxy = completion.Proxy
	}
	target.UpdatedAt = now
	if err := p.saveLocked(); err != nil {
		return "", err
	}
	return target.ID, nil
}

// Get returns a copy of one account.
func (p *Pool) Get(id string) (AccountSnapshot, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	account, ok := p.accounts[id]
	if !ok {
		return AccountSnapshot{}, false
	}
	return copyAccount(account), true
}

// List returns all accounts in deterministic creation order.
func (p *Pool) List() []AccountSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
	accounts := make([]*Account, 0, len(p.accounts))
	for _, account := range p.accounts {
		accounts = append(accounts, account)
	}
	sort.Slice(accounts, func(i, j int) bool {
		if accounts[i].CreatedAt.Equal(accounts[j].CreatedAt) {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].CreatedAt.Before(accounts[j].CreatedAt)
	})
	out := make([]AccountSnapshot, len(accounts))
	for i, account := range accounts {
		out[i] = copyAccount(account)
	}
	return out
}

// SetEnabled toggles an account and persists the change.
func (p *Pool) SetEnabled(id string, enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	account.Enabled = enabled
	account.UpdatedAt = p.now()
	return p.saveLocked()
}

// PatchFields is an explicit-account-patch structure; nil means unchanged.
type PatchFields struct {
	Label           *string
	Proxy           *string
	WebSessionToken *string
	WebAccountID    *string
}

// Patch updates mutable non-OAuth fields and persists them.
func (p *Pool) Patch(id string, patch PatchFields) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	if patch.Label != nil {
		account.Label = strings.TrimSpace(*patch.Label)
	}
	if patch.Proxy != nil {
		account.Proxy = strings.TrimSpace(*patch.Proxy)
	}
	if patch.WebSessionToken != nil {
		account.WebSessionToken = strings.TrimSpace(*patch.WebSessionToken)
	}
	if patch.WebAccountID != nil {
		account.WebAccountID = strings.TrimSpace(*patch.WebAccountID)
	}
	account.UpdatedAt = p.now()
	return p.saveLocked()
}

// Remove deletes an account. In-memory refresh locks are intentionally kept:
// a lock object may already be held by an in-flight refresh and deleting the
// map entry would permit a second lock for the same account ID.
func (p *Pool) Remove(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.accounts[id]; !ok {
		return os.ErrNotExist
	}
	delete(p.accounts, id)
	for key, pin := range p.sessions {
		if pin.AccountID == id {
			delete(p.sessions, key)
		}
	}
	return p.saveLocked()
}

// Summary contains readiness statistics.
type Summary struct {
	Total     int `json:"total"`
	Enabled   int `json:"enabled"`
	Healthy   int `json:"healthy"`
	Cooling   int `json:"cooling"`
	WithQuota int `json:"withQuota"`
}

// Summary counts accounts under a single consistent lock.
func (p *Pool) Summary() Summary {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := p.now()
	var out Summary
	for _, account := range p.accounts {
		out.Total++
		if account.Enabled {
			out.Enabled++
		}
		if account.Quota != nil {
			out.WithQuota++
		}
		cooling := account.CooldownUntil.After(now)
		if cooling {
			out.Cooling++
		}
		if account.Enabled && !cooling && account.AccessToken != "" {
			out.Healthy++
		}
	}
	return out
}

// GlobalStats aggregates operational counters across every account. The most
// recent non-empty error and usage timestamp are retained for operator context.
func (p *Pool) GlobalStats() Stats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out Stats
	for _, account := range p.accounts {
		stats := account.Stats
		out.Requests += stats.Requests
		out.Successes += stats.Successes
		out.Failures += stats.Failures
		out.AuthFailures += stats.AuthFailures
		out.QuotaFailures += stats.QuotaFailures
		out.TransientFailures += stats.TransientFailures
		out.ClientFailures += stats.ClientFailures
		out.InputTokens += stats.InputTokens
		out.OutputTokens += stats.OutputTokens
		if stats.LastUsedAt.After(out.LastUsedAt) {
			out.LastUsedAt = stats.LastUsedAt
			out.LastStatus = stats.LastStatus
			out.LastError = stats.LastError
			out.LastLatencyMS = stats.LastLatencyMS
		}
	}
	return out
}

// ErrNoAvailableAccounts means no enabled account is currently outside cooldown.
var ErrNoAvailableAccounts = errors.New("pool: no enabled healthy accounts are available")

func selectable(account *Account, now time.Time) bool {
	return account != nil && account.Enabled && !account.CooldownUntil.After(now) && account.AccessToken != ""
}

func quotaEmpty(account *Account) bool {
	return account.Quota != nil && account.Quota.ComputeRemainingPercent() <= 0
}

// Acquire atomically selects an account, increments its request counter, and
// pins the session key to it. Selection is least-recently-used with accounts
// whose measured quota is empty deferred until all non-empty accounts are cool.
func (p *Pool) Acquire(sessionKey string) (AccountSnapshot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for key, pin := range p.sessions {
		if !pin.ExpiresAt.After(now) {
			delete(p.sessions, key)
		}
	}
	var chosen *Account
	if sessionKey != "" {
		if pin, ok := p.sessions[sessionKey]; ok {
			if account := p.accounts[pin.AccountID]; selectable(account, now) {
				chosen = account
			} else {
				delete(p.sessions, sessionKey)
			}
		}
	}
	if chosen == nil {
		candidates := make([]*Account, 0, len(p.accounts))
		for _, account := range p.accounts {
			if selectable(account, now) {
				candidates = append(candidates, account)
			}
		}
		if len(candidates) == 0 {
			return AccountSnapshot{}, ErrNoAvailableAccounts
		}
		sort.Slice(candidates, func(i, j int) bool {
			iEmpty, jEmpty := quotaEmpty(candidates[i]), quotaEmpty(candidates[j])
			if iEmpty != jEmpty {
				return !iEmpty
			}
			iLast, jLast := candidates[i].LastUsedAt, candidates[j].LastUsedAt
			if !iLast.Equal(jLast) {
				if iLast.IsZero() {
					return true
				}
				if jLast.IsZero() {
					return false
				}
				return iLast.Before(jLast)
			}
			return candidates[i].ID < candidates[j].ID
		})
		chosen = candidates[0]
	}
	chosen.Stats.Requests++
	chosen.LastUsedAt = now
	chosen.Stats.LastUsedAt = now
	if sessionKey != "" {
		p.sessions[sessionKey] = SessionPin{AccountID: chosen.ID, ExpiresAt: now.Add(p.sessionTTL)}
	}
	return copyAccount(chosen), nil
}

// UnpinSession removes affinity, normally after a quota exhaustion signal.
func (p *Pool) UnpinSession(sessionKey string) {
	if sessionKey == "" {
		return
	}
	p.mu.Lock()
	delete(p.sessions, sessionKey)
	p.mu.Unlock()
}

// RecordSuccess marks the most recent upstream interaction successful.
func (p *Pool) RecordSuccess(id string, latency time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return
	}
	account.Stats.Successes++
	account.Stats.LastError = ""
	account.Stats.LastLatencyMS = latency.Milliseconds()
}

func redactAccountSecrets(account *Account, message string) string {
	if message == "" || account == nil {
		return message
	}
	secrets := []string{
		account.AccessToken,
		account.RefreshToken,
		account.IDToken,
		account.WebSessionToken,
	}
	if account.Proxy != "" {
		secrets = append(secrets, account.Proxy)
		if proxy, err := egress.Parse(account.Proxy); err == nil && proxy != nil && proxy.Pass != "" {
			secrets = append(secrets, proxy.Pass)
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		if secret != "" {
			if secret == account.Proxy {
				message = strings.ReplaceAll(message, secret, egress.Mask(secret))
			} else {
				message = strings.ReplaceAll(message, secret, "[redacted]")
			}
		}
	}
	return message
}

// RecordFailure records a categorized failure without persisting every noisy
// request statistic synchronously to disk.
func (p *Pool) RecordFailure(id, category string, status int, latency time.Duration, message string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return
	}
	account.Stats.Failures++
	account.Stats.LastStatus = status
	account.Stats.LastLatencyMS = latency.Milliseconds()
	message = redactAccountSecrets(account, message)
	if len(message) > 300 {
		message = message[:300]
	}
	account.Stats.LastError = message
	switch category {
	case "auth":
		account.Stats.AuthFailures++
	case "quota":
		account.Stats.QuotaFailures++
	case "transient":
		account.Stats.TransientFailures++
	case "client":
		account.Stats.ClientFailures++
	}
}

// AddTokenUsage adds token accounting extracted from final response objects.
func (p *Pool) AddTokenUsage(id string, inputTokens, outputTokens int64) {
	p.mu.Lock()
	account, ok := p.accounts[id]
	if ok {
		account.Stats.InputTokens += inputTokens
		account.Stats.OutputTokens += outputTokens
	}
	p.mu.Unlock()
}

// SetCooldown puts an account into cooldown until the specified instant.
// Unlike noisy request counters, cooldowns are control-plane state and are
// persisted immediately so a restart cannot accidentally reuse an exhausted
// account before its server-supplied reset time.
func (p *Pool) SetCooldown(id, source string, until time.Time, reason string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	now := p.now()
	if !until.After(now) {
		return nil
	}
	// Keep the strongest (latest) cooldown instead of letting a short generic
	// cooldown erase a precise quota reset time.
	if account.CooldownUntil.After(until) {
		return nil
	}
	account.CooldownUntil = until
	account.CooldownSource = source
	if len(reason) > 240 {
		reason = reason[:240]
	}
	account.CooldownReason = reason
	account.UpdatedAt = now
	return p.saveLocked()
}

// UpdateQuota stores a quota snapshot and applies the specified cooldown rule:
// quota-originated cooldowns are cleared when quota is healthy, while upstream
// cooldowns are never cleared by quota inspection.
func (p *Pool) UpdateQuota(id string, snapshot quota.Snapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	snapshot.RemainingPercent = snapshot.ComputeRemainingPercent()
	account.Quota = cloneQuota(&snapshot)
	now := p.now()
	if !snapshot.Allowed || snapshot.LimitReached {
		until, ok := snapshot.EarliestActiveReset(now)
		if !ok {
			until = now.Add(10 * time.Minute)
		}
		if !account.CooldownUntil.After(until) {
			account.CooldownUntil = until
			account.CooldownSource = "quota"
			account.CooldownReason = "ChatGPT web quota exhausted"
		}
	} else if account.CooldownSource == "quota" {
		account.CooldownUntil = time.Time{}
		account.CooldownSource = ""
		account.CooldownReason = ""
	}
	account.UpdatedAt = now
	return p.saveLocked()
}

// RefreshFunc exchanges a refresh token for a new token set. It is supplied by
// the oauth package or by tests.
type RefreshFunc func(ctx context.Context, account AccountSnapshot) (oauth.TokenSet, error)

func (p *Pool) refreshLockFor(id string) *sync.Mutex {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	lock, ok := p.refreshLock[id]
	if !ok {
		lock = &sync.Mutex{}
		p.refreshLock[id] = lock
	}
	return lock
}

func (p *Pool) tokenFreshLockedSnapshot(id string, margin time.Duration) (AccountSnapshot, bool, bool) {
	account, ok := p.accounts[id]
	if !ok {
		return AccountSnapshot{}, false, false
	}
	fresh := account.AccessToken != "" && p.now().Before(account.TokenExpiresAt.Add(-margin))
	return copyAccount(account), true, fresh
}

// EnsureFreshToken proactively refreshes when now >= expiresAt-margin. The
// per-account mutex serializes refresh-token rotation across all goroutines.
func (p *Pool) EnsureFreshToken(ctx context.Context, id string, margin time.Duration, refresh RefreshFunc) (string, error) {
	p.mu.RLock()
	snapshot, exists, fresh := p.tokenFreshLockedSnapshot(id, margin)
	p.mu.RUnlock()
	if !exists {
		return "", os.ErrNotExist
	}
	if fresh {
		return snapshot.AccessToken, nil
	}
	return p.refreshSerialized(ctx, snapshot, "", false, margin, refresh)
}

// ForceRefreshToken refreshes after an upstream 401, but only if no competing
// goroutine has already rotated away from failedAccessToken. This is the key
// protection against double-spending a rotated refresh token.
func (p *Pool) ForceRefreshToken(ctx context.Context, id, failedAccessToken string, refresh RefreshFunc) (string, error) {
	p.mu.RLock()
	snapshot, exists, _ := p.tokenFreshLockedSnapshot(id, 0)
	p.mu.RUnlock()
	if !exists {
		return "", os.ErrNotExist
	}
	return p.refreshSerialized(ctx, snapshot, failedAccessToken, true, 0, refresh)
}

func (p *Pool) refreshSerialized(ctx context.Context, first AccountSnapshot, failedAccessToken string, force bool, margin time.Duration, refresh RefreshFunc) (string, error) {
	if refresh == nil {
		return "", errors.New("pool: token refresher is not configured")
	}
	lock := p.refreshLockFor(first.ID)
	lock.Lock()
	defer lock.Unlock()

	p.mu.RLock()
	snapshot, exists, fresh := p.tokenFreshLockedSnapshot(first.ID, margin)
	p.mu.RUnlock()
	if !exists {
		return "", os.ErrNotExist
	}
	if !force && fresh {
		return snapshot.AccessToken, nil
	}
	if force && failedAccessToken != "" && snapshot.AccessToken != "" && snapshot.AccessToken != failedAccessToken {
		// Another goroutine already performed the forced rotation while we were
		// waiting for this account's refresh mutex.
		return snapshot.AccessToken, nil
	}
	if snapshot.RefreshToken == "" || snapshot.ClientID == "" {
		return "", errors.New("pool: account has no refresh token or issued OAuth client ID")
	}
	token, err := refresh(ctx, snapshot)
	if err != nil {
		return "", err
	}
	if token.AccessToken == "" || token.RefreshToken == "" {
		return "", errors.New("pool: refresher returned incomplete credentials")
	}

	p.mu.Lock()
	account, ok := p.accounts[first.ID]
	if !ok {
		p.mu.Unlock()
		return "", os.ErrNotExist
	}
	if account.TokenVersion != snapshot.TokenVersion {
		// A reconnect/import updated credentials while the network refresh was
		// in flight. Never overwrite those newer credentials with a stale grant.
		current := account.AccessToken
		p.mu.Unlock()
		if current == "" {
			return "", errors.New("pool: credentials changed during refresh and no access token is available")
		}
		return current, nil
	}
	account.AccessToken = token.AccessToken
	account.RefreshToken = token.RefreshToken
	if token.IDToken != "" {
		account.IDToken = token.IDToken
	}
	if token.Scope != "" {
		account.Scope = token.Scope
	}
	if token.ExpiresAt.IsZero() && token.ExpiresIn > 0 {
		token.ExpiresAt = p.now().Add(time.Duration(token.ExpiresIn) * time.Second)
	}
	account.TokenExpiresAt = token.ExpiresAt
	if token.Email != "" {
		account.Email = token.Email
	}
	if token.Subject != "" {
		account.Subject = token.Subject
	}
	if token.Name != "" {
		account.Name = token.Name
	}
	if token.ChatGPTAccountID != "" {
		account.ChatGPTAccountID = token.ChatGPTAccountID
	}
	account.TokenVersion++
	account.UpdatedAt = p.now()
	// This save is intentionally synchronous. A rotated refresh token must be
	// durable before any goroutine can use the new access token.
	err = p.saveLocked()
	newAccess := account.AccessToken
	p.mu.Unlock()
	if err != nil {
		return "", fmt.Errorf("pool: persist rotated credentials: %w", err)
	}
	return newAccess, nil
}

// PublicAccount is the admin-safe account representation. It contains only
// booleans and short suffix hints for credential material.
type PublicAccount struct {
	ID                 string          `json:"id"`
	Label              string          `json:"label"`
	Email              string          `json:"email,omitempty"`
	Subject            string          `json:"sub,omitempty"`
	Name               string          `json:"name,omitempty"`
	ChatGPTAccountID   string          `json:"chatgptAccountId,omitempty"`
	ClientID           string          `json:"clientId,omitempty"`
	HasAccessToken     bool            `json:"hasAccessToken"`
	AccessTokenHint    string          `json:"accessTokenHint,omitempty"`
	HasRefreshToken    bool            `json:"hasRefreshToken"`
	RefreshTokenHint   string          `json:"refreshTokenHint,omitempty"`
	Scope              string          `json:"scope,omitempty"`
	TokenExpiresAt     time.Time       `json:"tokenExpiresAt,omitempty"`
	Proxy              string          `json:"proxy,omitempty"`
	HasWebSessionToken bool            `json:"hasWebSessionToken"`
	WebTokenHint       string          `json:"webTokenHint,omitempty"`
	WebAccountID       string          `json:"webAccountId,omitempty"`
	Enabled            bool            `json:"enabled"`
	CreatedAt          time.Time       `json:"createdAt"`
	UpdatedAt          time.Time       `json:"updatedAt"`
	LastUsedAt         time.Time       `json:"lastUsedAt,omitempty"`
	CooldownUntil      time.Time       `json:"cooldownUntil,omitempty"`
	CooldownSource     string          `json:"cooldownSource,omitempty"`
	CooldownReason     string          `json:"cooldownReason,omitempty"`
	Quota              *quota.Snapshot `json:"quota,omitempty"`
	Stats              Stats           `json:"stats"`
}

func secretHint(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) <= 4 {
		return "***"
	}
	return "***" + secret[len(secret)-4:]
}

// Public converts an account snapshot into a secret-free admin view.
func Public(account AccountSnapshot, maskedProxy string) PublicAccount {
	return PublicAccount{
		ID:                 account.ID,
		Label:              account.Label,
		Email:              account.Email,
		Subject:            account.Subject,
		Name:               account.Name,
		ChatGPTAccountID:   account.ChatGPTAccountID,
		ClientID:           account.ClientID,
		HasAccessToken:     account.AccessToken != "",
		AccessTokenHint:    secretHint(account.AccessToken),
		HasRefreshToken:    account.RefreshToken != "",
		RefreshTokenHint:   secretHint(account.RefreshToken),
		Scope:              account.Scope,
		TokenExpiresAt:     account.TokenExpiresAt,
		Proxy:              maskedProxy,
		HasWebSessionToken: account.WebSessionToken != "",
		WebTokenHint:       secretHint(account.WebSessionToken),
		WebAccountID:       account.WebAccountID,
		Enabled:            account.Enabled,
		CreatedAt:          account.CreatedAt,
		UpdatedAt:          account.UpdatedAt,
		LastUsedAt:         account.LastUsedAt,
		CooldownUntil:      account.CooldownUntil,
		CooldownSource:     account.CooldownSource,
		CooldownReason:     account.CooldownReason,
		Quota:              cloneQuota(account.Quota),
		Stats:              account.Stats,
	}
}

// Export serializes accounts. full=true is a backup containing credential
// material and must only be exposed behind admin authentication; full=false is
// the sanitized representation.
func (p *Pool) Export(full bool) ([]byte, error) {
	accounts := p.List()
	if full {
		payload := map[string]any{
			"version":    stateVersion,
			"hostId":     p.HostID(),
			"exportedAt": p.now().Format(time.RFC3339Nano),
			"accounts":   accounts,
		}
		return json.MarshalIndent(payload, "", "  ")
	}
	public := make([]PublicAccount, 0, len(accounts))
	for _, account := range accounts {
		public = append(public, Public(account, maskProxyForExport(account.Proxy)))
	}
	payload := map[string]any{
		"version":    stateVersion,
		"hostId":     p.HostID(),
		"exportedAt": p.now().Format(time.RFC3339Nano),
		"accounts":   public,
	}
	return json.MarshalIndent(payload, "", "  ")
}

func maskProxyForExport(raw string) string {
	return egress.Mask(raw)
}

// ImportResult summarizes a batch import.
type ImportResult struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
	Skipped int `json:"skipped"`
}

// ImportAccounts imports either an array or an object containing an accounts
// array. Full backups round-trip; partial account objects are accepted when
// they carry enough identity or credential material to be useful.
func (p *Pool) ImportAccounts(raw []byte) (ImportResult, error) {
	var items []json.RawMessage
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ImportResult{}, errors.New("pool: import body is empty")
	}
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &items); err != nil {
			return ImportResult{}, fmt.Errorf("pool: import array is invalid: %w", err)
		}
	} else {
		var object struct {
			Accounts []json.RawMessage `json:"accounts"`
		}
		if err := json.Unmarshal(raw, &object); err != nil || object.Accounts == nil {
			return ImportResult{}, errors.New("pool: import must be an account array or an object with accounts")
		}
		items = object.Accounts
	}
	var result ImportResult
	for _, item := range items {
		var account Account
		if err := json.Unmarshal(item, &account); err != nil {
			result.Skipped++
			continue
		}
		var presence map[string]any
		_ = json.Unmarshal(item, &presence)
		if account.AccessToken == "" && account.RefreshToken == "" && account.Subject == "" && account.Email == "" {
			result.Skipped++
			continue
		}
		updated, err := p.mergeImported(account, presence)
		if err != nil {
			return result, err
		}
		if updated {
			result.Updated++
		} else {
			result.Added++
		}
	}
	return result, nil
}

func (p *Pool) mergeImported(imported Account, presence map[string]any) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var target *Account
	if imported.ID != "" {
		target = p.accounts[imported.ID]
	}
	if target == nil && imported.Subject != "" {
		for _, candidate := range p.accounts {
			if candidate.Subject != "" && candidate.Subject == imported.Subject {
				target = candidate
				break
			}
		}
	}
	if target == nil && imported.ChatGPTAccountID != "" {
		for _, candidate := range p.accounts {
			if candidate.ChatGPTAccountID != "" && candidate.ChatGPTAccountID == imported.ChatGPTAccountID {
				target = candidate
				break
			}
		}
	}
	if target == nil && imported.Email != "" {
		for _, candidate := range p.accounts {
			if candidate.Email != "" && strings.EqualFold(candidate.Email, imported.Email) {
				target = candidate
				break
			}
		}
	}
	now := p.now()
	updated := target != nil
	if target == nil {
		id := imported.ID
		if id == "" {
			var err error
			id, err = randomID("acct")
			if err != nil {
				return false, err
			}
		}
		target = &Account{ID: id, CreatedAt: now, Enabled: true}
		if imported.CreatedAt.IsZero() {
			imported.CreatedAt = now
		}
		p.accounts[id] = target
	}
	// Metadata and credentials are merged field-by-field so a sanitized import
	// cannot erase existing secrets with empty values.
	if imported.Label != "" {
		target.Label = imported.Label
	}
	if imported.Email != "" {
		target.Email = imported.Email
	}
	if imported.Subject != "" {
		target.Subject = imported.Subject
	}
	if imported.Name != "" {
		target.Name = imported.Name
	}
	if imported.ChatGPTAccountID != "" {
		target.ChatGPTAccountID = imported.ChatGPTAccountID
	}
	if imported.ClientID != "" {
		target.ClientID = imported.ClientID
	}
	if imported.AccessToken != "" {
		target.AccessToken = imported.AccessToken
	}
	if imported.RefreshToken != "" {
		target.RefreshToken = imported.RefreshToken
	}
	if imported.IDToken != "" {
		target.IDToken = imported.IDToken
	}
	if imported.Scope != "" {
		target.Scope = imported.Scope
	}
	if !imported.TokenExpiresAt.IsZero() {
		target.TokenExpiresAt = imported.TokenExpiresAt
	}
	if _, present := presence["proxy"]; present {
		target.Proxy = imported.Proxy
	}
	if imported.WebSessionToken != "" {
		target.WebSessionToken = imported.WebSessionToken
	}
	if imported.WebAccountID != "" {
		target.WebAccountID = imported.WebAccountID
	}
	if _, present := presence["enabled"]; present {
		target.Enabled = imported.Enabled
	}
	if !imported.CreatedAt.IsZero() {
		target.CreatedAt = imported.CreatedAt
	}
	target.TokenVersion++
	target.UpdatedAt = now
	if err := p.saveLocked(); err != nil {
		return false, err
	}
	return updated, nil
}
