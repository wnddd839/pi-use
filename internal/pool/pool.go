// Package pool owns the durable ChatGPT account pool, account selection,
// per-account token-refresh serialization, session affinity, cooldowns, and
// sanitized account views.
package pool

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/atomicwrite"
	"pi-codex/internal/egress"
	"pi-codex/internal/oauth"
	"pi-codex/internal/quota"
)

const (
	stateVersion            = 1
	maxSessionPins          = 10_000
	sessionPinSweepInterval = time.Minute
	refreshServiceTimeout   = 30 * time.Second
	probeFailurePenalty     = time.Minute
)

// Stats are operational counters. They are safe to expose because they never
// contain credential material; LastError is sanitized before storage.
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

type pendingCredentialGrant struct {
	AccessToken      string
	RefreshToken     string
	IDToken          string
	Scope            string
	ExpiresAt        time.Time
	Email            string
	Subject          string
	Name             string
	ChatGPTAccountID string
	Generation       uint64
}

// Account is the persisted credential and metadata record. Secret fields are
// never emitted by PublicAccount. The two cooldown slots are independent:
// upstream failures must never be cleared by a healthy web-quota refresh.
type Account struct {
	ID                   string    `json:"id"`
	Label                string    `json:"label"`
	Email                string    `json:"email,omitempty"`
	Subject              string    `json:"sub,omitempty"`
	Name                 string    `json:"name,omitempty"`
	ChatGPTAccountID     string    `json:"chatgptAccountId,omitempty"`
	HostID               string    `json:"hostId,omitempty"`
	ClientID             string    `json:"clientId,omitempty"`
	AccessToken          string    `json:"accessToken,omitempty"`
	RefreshToken         string    `json:"refreshToken,omitempty"`
	IDToken              string    `json:"idToken,omitempty"`
	Scope                string    `json:"scope,omitempty"`
	TokenExpiresAt       time.Time `json:"tokenExpiresAt,omitempty"`
	CredentialGeneration uint64    `json:"credentialGeneration,omitempty"`
	Proxy                string    `json:"proxy,omitempty"`
	WebSessionToken      string    `json:"webSessionToken,omitempty"`
	WebSessionCookie     string    `json:"webSessionCookie,omitempty"`
	WebAccountID         string    `json:"webAccountId,omitempty"`
	WebTokenVersion      uint64    `json:"webTokenVersion,omitempty"`
	Enabled              bool      `json:"enabled"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
	LastUsedAt           time.Time `json:"lastUsedAt,omitempty"`

	UpstreamCooldownUntil     time.Time `json:"upstreamCooldownUntil,omitempty"`
	UpstreamCooldownReason    string    `json:"upstreamCooldownReason,omitempty"`
	UpstreamCooldownCategory  string    `json:"upstreamCooldownCategory,omitempty"`
	UpstreamCooldownEstimated bool      `json:"upstreamCooldownEstimated,omitzero"`
	CooldownModel             string    `json:"cooldownModel,omitempty"`
	QuotaCooldownUntil        time.Time `json:"quotaCooldownUntil,omitempty"`
	QuotaCooldownReason       string    `json:"quotaCooldownReason,omitempty"`

	// Legacy derived fields are retained for older state files and admin/API
	// compatibility. Selection logic uses the independent slots above.
	CooldownUntil  time.Time `json:"cooldownUntil,omitempty"`
	CooldownSource string    `json:"cooldownSource,omitempty"`
	CooldownReason string    `json:"cooldownReason,omitempty"`

	Quota            *quota.Snapshot `json:"quota,omitempty"`
	Stats            Stats           `json:"stats"`
	RotationDays     []RotationDay   `json:"rotationDays,omitempty"`
	UsageBuckets     []usageBucket   `json:"usageBuckets,omitempty"`
	QuotaRoundActive bool            `json:"quotaRoundActive,omitempty"`

	// pendingRotation is intentionally unexported and therefore never present
	// in JSON, exports, or fast-path AccountSnapshot credential fields. It is
	// exposed only after the rotated grant has been atomically persisted.
	pendingRotation *pendingCredentialGrant

	// Runtime scheduling telemetry (never persisted to disk).
	inFlight            int
	lastPick            uint64
	consecutiveFailures int
	failurePenaltyUntil time.Time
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
	Version              int       `json:"version"`
	HostID               string    `json:"hostId"`
	RecoveryModel        string    `json:"recoveryModel,omitempty"`
	CredentialGeneration uint64    `json:"credentialGeneration,omitempty"`
	Accounts             []Account `json:"accounts"`
}

// Pool is safe for concurrent use.
type Pool struct {
	mu              sync.RWMutex
	path            string
	hostID          string
	recoveryModel   string
	credGen         uint64
	accounts        map[string]*Account
	sessionTTL      time.Duration
	sessions        map[string]SessionPin
	lastSweep       time.Time
	pickSequence    uint64
	refreshMu       sync.Mutex
	refreshLock     map[string]*sync.Mutex
	now             func() time.Time
	fileLock        *stateFileLock
	closeOnce       sync.Once
	closeErr        error
	recoveryChanged chan struct{}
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
	fileLock, err := acquireStateFileLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	p := &Pool{
		path:        path,
		accounts:    make(map[string]*Account),
		sessionTTL:  sessionTTL,
		sessions:    make(map[string]SessionPin),
		refreshLock: make(map[string]*sync.Mutex),
		now:         now,
		fileLock:    fileLock,
	}
	closeOnError := func(err error) (*Pool, error) {
		_ = fileLock.Close()
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		hostID, err := randomUUID()
		if err != nil {
			return closeOnError(err)
		}
		p.hostID = hostID
		p.mu.Lock()
		err = p.saveLocked()
		p.mu.Unlock()
		if err != nil {
			return closeOnError(err)
		}
		return p, nil
	}
	if err != nil {
		return closeOnError(err)
	}
	var state stateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return closeOnError(fmt.Errorf("pool: state file is invalid JSON: %w", err))
	}
	p.hostID = strings.ToLower(strings.TrimPrefix(state.HostID, "urn:uuid:"))
	if p.hostID == "" {
		p.hostID, err = randomUUID()
		if err != nil {
			return closeOnError(err)
		}
	}
	p.credGen = state.CredentialGeneration
	p.recoveryModel = state.RecoveryModel
	for i := range state.Accounts {
		account := state.Accounts[i]
		if account.ID == "" {
			account.ID, err = randomID("acct")
			if err != nil {
				return closeOnError(err)
			}
		}
		migrateLegacyCooldown(&account)
		syncLegacyCooldown(&account)
		if account.CredentialGeneration > p.credGen {
			p.credGen = account.CredentialGeneration
		}
		copy := account
		p.accounts[account.ID] = &copy
	}
	if state.Version == 0 || len(state.Accounts) != len(p.accounts) || state.CredentialGeneration != p.credGen {
		p.mu.Lock()
		_ = p.saveLocked()
		p.mu.Unlock()
	}
	return p, nil
}

func migrateLegacyCooldown(account *Account) {
	if account == nil {
		return
	}
	if !account.CooldownUntil.IsZero() && account.UpstreamCooldownUntil.IsZero() && account.QuotaCooldownUntil.IsZero() {
		if account.CooldownSource == "quota" {
			account.QuotaCooldownUntil = account.CooldownUntil
			account.QuotaCooldownReason = account.CooldownReason
		} else {
			account.UpstreamCooldownUntil = account.CooldownUntil
			account.UpstreamCooldownReason = account.CooldownReason
		}
	}
	if account.UpstreamCooldownUntil.IsZero() || account.UpstreamCooldownCategory != "" {
		return
	}
	reason := strings.ToLower(account.UpstreamCooldownReason)
	if strings.Contains(reason, "http 429") || strings.Contains(reason, "(quota") || strings.HasPrefix(reason, "upstream quota error") {
		account.UpstreamCooldownCategory = "quota"
		account.UpstreamCooldownEstimated = strings.HasSuffix(reason, "[backoff]") || strings.HasSuffix(reason, "[cached-quota]") || strings.HasSuffix(reason, "(quota, verified available)")
	}
}

func (account *Account) clearUpstreamCooldown() {
	account.UpstreamCooldownUntil = time.Time{}
	account.UpstreamCooldownReason = ""
	account.UpstreamCooldownCategory = ""
	account.UpstreamCooldownEstimated = false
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

// Close flushes control-plane state and releases the single-owner state lock.
func (p *Pool) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		overrides := make(map[string]*Account)
		for id, account := range p.accounts {
			if account.pendingRotation == nil {
				continue
			}
			staged := applyRotation(account, account.pendingRotation, p.now())
			overrides[id] = &staged
		}
		p.closeErr = p.saveLockedWithOverrides(overrides, nil)
		if p.closeErr == nil {
			for id, staged := range overrides {
				committed := *staged
				p.accounts[id] = &committed
			}
		}
		p.mu.Unlock()
		if err := p.fileLock.Close(); p.closeErr == nil {
			p.closeErr = err
		}
	})
	return p.closeErr
}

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
	copy.RotationDays = slices.Clone(account.RotationDays)
	copy.UsageBuckets = slices.Clone(account.UsageBuckets)
	return AccountSnapshot{Account: copy}
}

func copyAccountForState(account *Account) Account {
	copy := *account
	copy.Quota = cloneQuota(account.Quota)
	return copy
}

func (p *Pool) saveLocked() error {
	return p.saveLockedWithOverrides(nil, nil)
}

func (p *Pool) saveLockedWithOverrides(overrides map[string]*Account, additions []*Account) error {
	defer p.signalRecoveryLocked()
	accounts := make([]Account, 0, len(p.accounts)+len(additions))
	for id, account := range p.accounts {
		source := account
		if override, ok := overrides[id]; ok && override != nil {
			source = override
		}
		accounts = append(accounts, copyAccountForState(source))
	}
	for _, account := range additions {
		if account != nil {
			accounts = append(accounts, copyAccountForState(account))
		}
	}
	sort.Slice(accounts, func(i, j int) bool {
		if accounts[i].CreatedAt.Equal(accounts[j].CreatedAt) {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].CreatedAt.Before(accounts[j].CreatedAt)
	})
	state := stateFile{Version: stateVersion, HostID: p.hostID, RecoveryModel: p.recoveryModel, CredentialGeneration: p.credGen, Accounts: accounts}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicwrite.Write(p.path, data, 0o600)
}

func (p *Pool) nextCredentialGenerationLocked() uint64 {
	p.credGen++
	if p.credGen == 0 {
		p.credGen = 1
	}
	return p.credGen
}

func (p *Pool) findOAuthTargetIDLocked(completion oauth.Completion) string {
	if completion.AccountID != "" {
		if _, ok := p.accounts[completion.AccountID]; ok {
			return completion.AccountID
		}
	}
	if completion.Token.Subject != "" {
		ids := sortedAccountIDs(p.accounts)
		for _, id := range ids {
			account := p.accounts[id]
			if account.Subject != "" && account.Subject == completion.Token.Subject {
				return id
			}
		}
	}
	if completion.Token.ChatGPTAccountID != "" {
		ids := sortedAccountIDs(p.accounts)
		for _, id := range ids {
			account := p.accounts[id]
			if account.ChatGPTAccountID != "" && account.ChatGPTAccountID == completion.Token.ChatGPTAccountID {
				return id
			}
		}
	}
	if completion.Token.Email != "" {
		ids := sortedAccountIDs(p.accounts)
		for _, id := range ids {
			account := p.accounts[id]
			if account.Email != "" && strings.EqualFold(account.Email, completion.Token.Email) {
				return id
			}
		}
	}
	return ""
}

func sortedAccountIDs(accounts map[string]*Account) []string {
	ids := make([]string, 0, len(accounts))
	for id := range accounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func identityConflict(account *Account, token oauth.TokenSet) bool {
	if account == nil {
		return false
	}
	if account.Subject != "" && token.Subject != "" && account.Subject != token.Subject {
		return true
	}
	return account.ChatGPTAccountID != "" && token.ChatGPTAccountID != "" && account.ChatGPTAccountID != token.ChatGPTAccountID
}

// UpsertOAuth persists a newly completed OAuth account, deduplicating by the
// reconnect account ID, OpenAI subject, ChatGPT account ID, then email.
func (p *Pool) UpsertOAuth(completion oauth.Completion) (string, error) {
	if completion.Token.AccessToken == "" || completion.Token.RefreshToken == "" {
		return "", errors.New("pool: OAuth completion is missing access or refresh token")
	}
	for {
		p.mu.RLock()
		targetID := p.findOAuthTargetIDLocked(completion)
		p.mu.RUnlock()
		prospectiveID := targetID
		if prospectiveID == "" {
			var err error
			prospectiveID, err = randomID("acct")
			if err != nil {
				return "", err
			}
		}
		lock := p.refreshLockFor(prospectiveID)
		lock.Lock()
		p.mu.Lock()
		currentTargetID := p.findOAuthTargetIDLocked(completion)
		if currentTargetID != targetID {
			p.mu.Unlock()
			lock.Unlock()
			continue
		}
		id, err := p.upsertOAuthLocked(completion, currentTargetID, prospectiveID)
		p.mu.Unlock()
		lock.Unlock()
		if err != nil {
			return "", err
		}
		return id, nil
	}
}

func (p *Pool) upsertOAuthLocked(completion oauth.Completion, targetID, prospectiveID string) (string, error) {
	now := p.now()
	var staged Account
	isNew := targetID == ""
	if isNew {
		staged = Account{ID: prospectiveID, Enabled: true, CreatedAt: now}
	} else {
		existing := p.accounts[targetID]
		if existing == nil {
			return "", os.ErrNotExist
		}
		staged = *existing
		staged.Quota = cloneQuota(existing.Quota)
	}
	conflict := !isNew && identityConflict(&staged, completion.Token)
	if conflict && !completion.AllowIdentityReplace {
		return "", errors.New("pool: OAuth identity does not match the existing account; pass allowIdentityReplace to replace it")
	}
	if conflict && completion.AllowIdentityReplace {
		staged.RotationDays = nil
		staged.UsageBuckets = nil
		staged.QuotaRoundActive = false
		staged.WebSessionToken = ""
		staged.WebSessionCookie = ""
		staged.WebAccountID = ""
		staged.WebTokenVersion++
		staged.Quota = nil
		staged.QuotaCooldownUntil = time.Time{}
		staged.QuotaCooldownReason = ""
		for key, pin := range p.sessions {
			if pin.AccountID == staged.ID {
				delete(p.sessions, key)
			}
		}
	}
	if completion.Label != "" {
		staged.Label = completion.Label
	} else if staged.Label == "" {
		staged.Label = completion.Token.Email
		if staged.Label == "" {
			staged.Label = completion.Token.Name
		}
	}
	staged.Email = completion.Token.Email
	staged.Subject = completion.Token.Subject
	staged.Name = completion.Token.Name
	staged.ChatGPTAccountID = completion.Token.ChatGPTAccountID
	if hostID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(completion.HostID)), "urn:uuid:"); hostID != "" {
		staged.HostID = hostID
	}
	staged.ClientID = completion.ClientID
	staged.AccessToken = completion.Token.AccessToken
	staged.RefreshToken = completion.Token.RefreshToken
	staged.IDToken = completion.Token.IDToken
	if completion.Token.Scope != "" {
		staged.Scope = completion.Token.Scope
	}
	staged.TokenExpiresAt = completion.Token.ExpiresAt
	// A successful sign-in is proof of fresh credentials: upstream/auth
	// cooldowns from the previous token set must not keep the account parked.
	staged.clearUpstreamCooldown()
	staged.consecutiveFailures = 0
	staged.CredentialGeneration = p.nextCredentialGenerationLocked()
	if completion.Proxy != "" && !egress.IsMaskedProxy(completion.Proxy) {
		staged.Proxy = completion.Proxy
	}
	staged.UpdatedAt = now
	staged.pendingRotation = nil
	syncLegacyCooldown(&staged)
	var err error
	if isNew {
		err = p.saveLockedWithOverrides(nil, []*Account{&staged})
	} else {
		err = p.saveLockedWithOverrides(map[string]*Account{staged.ID: &staged}, nil)
	}
	if err != nil {
		return "", err
	}
	committed := staged
	p.accounts[committed.ID] = &committed
	return committed.ID, nil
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
	Label            *string
	Proxy            *string
	WebSessionToken  *string
	WebSessionCookie *string
	WebAccountID     *string
}

// WithPatch previews an edit without publishing it to the account pool.
func (snapshot AccountSnapshot) WithPatch(patch PatchFields) AccountSnapshot {
	account := &snapshot.Account
	webChanged := false
	if patch.Label != nil {
		account.Label = strings.TrimSpace(*patch.Label)
	}
	if patch.Proxy != nil {
		proxy := strings.TrimSpace(*patch.Proxy)
		if !egress.IsMaskedProxy(proxy) {
			account.Proxy = proxy
		}
	}
	if patch.WebSessionToken != nil {
		value := strings.TrimSpace(*patch.WebSessionToken)
		if account.WebSessionToken != value {
			account.WebSessionToken = value
			webChanged = true
		}
	}
	if patch.WebSessionCookie != nil {
		value := strings.TrimSpace(*patch.WebSessionCookie)
		if account.WebSessionCookie != value {
			account.WebSessionCookie = value
			webChanged = true
		}
	}
	if patch.WebAccountID != nil {
		value := strings.TrimSpace(*patch.WebAccountID)
		if account.WebAccountID != value {
			account.WebAccountID = value
			webChanged = true
		}
	}
	if webChanged {
		account.WebTokenVersion++
		account.Quota = nil
		account.QuotaCooldownUntil = time.Time{}
		account.QuotaCooldownReason = ""
		syncLegacyCooldown(account)
	}
	return snapshot
}

// Patch updates mutable non-OAuth fields and persists them.
func (p *Pool) Patch(id string, patch PatchFields) error {
	return p.patch(id, patch, 0, nil)
}

// PatchWithQuota commits a validated binding and its first quota snapshot together.
func (p *Pool) PatchWithQuota(id string, patch PatchFields, expectedVersion uint64, snapshot quota.Snapshot) error {
	return p.patch(id, patch, expectedVersion, &snapshot)
}

func (p *Pool) patch(id string, patch PatchFields, expectedVersion uint64, snapshot *quota.Snapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	if snapshot != nil && account.WebTokenVersion != expectedVersion {
		return ErrWebTokenChanged
	}
	staged := AccountSnapshot{Account: *account}.WithPatch(patch)
	staged.UpdatedAt = p.now()
	if snapshot != nil {
		p.updateQuotaLocked(&staged.Account, *snapshot)
	}
	return p.saveAccountLocked(&staged.Account)
}

func (p *Pool) saveAccountLocked(staged *Account) error {
	if err := p.saveLockedWithOverrides(map[string]*Account{staged.ID: staged}, nil); err != nil {
		return err
	}
	p.accounts[staged.ID] = staged
	return nil
}

// Remove deletes an account. The per-account refresh lock is held so delete
// cannot race with token rotation for the same account.
func (p *Pool) Remove(id string) error {
	lock := p.refreshLockFor(id)
	lock.Lock()
	defer lock.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	backup := *account
	delete(p.accounts, id)
	removedPins := make(map[string]SessionPin)
	for key, pin := range p.sessions {
		if pin.AccountID == id {
			removedPins[key] = pin
			delete(p.sessions, key)
		}
	}
	if err := p.saveLocked(); err != nil {
		restored := backup
		p.accounts[id] = &restored
		for key, pin := range removedPins {
			p.sessions[key] = pin
		}
		return err
	}
	return nil
}

// Summary contains readiness statistics.
type Summary struct {
	Total     int `json:"total"`
	Enabled   int `json:"enabled"`
	Healthy   int `json:"healthy"`
	Cooling   int `json:"cooling"`
	WithQuota int `json:"withQuota"`
}

func effectiveCooldownUntil(account *Account) time.Time {
	if account == nil {
		return time.Time{}
	}
	until := account.UpstreamCooldownUntil
	if account.QuotaCooldownUntil.After(until) {
		until = account.QuotaCooldownUntil
	}
	return until
}

func syncLegacyCooldown(account *Account) {
	if account == nil {
		return
	}
	upstreamUntil := account.UpstreamCooldownUntil
	quotaUntil := account.QuotaCooldownUntil
	account.CooldownUntil = time.Time{}
	account.CooldownSource = ""
	account.CooldownReason = ""
	if upstreamUntil.IsZero() && quotaUntil.IsZero() {
		account.CooldownModel = ""
		account.QuotaRoundActive = false
		return
	}
	if upstreamUntil.After(quotaUntil) || upstreamUntil.Equal(quotaUntil) {
		account.CooldownUntil = upstreamUntil
		account.CooldownSource = "upstream"
		account.CooldownReason = account.UpstreamCooldownReason
		return
	}
	account.CooldownUntil = quotaUntil
	account.CooldownSource = "quota"
	account.CooldownReason = account.QuotaCooldownReason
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
		cooling := p.coolingLocked(account, now)
		if cooling {
			out.Cooling++
		}
		if p.selectable(account, now) {
			out.Healthy++
		}
	}
	return out
}

// GlobalStats aggregates operational counters across every account.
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

func (p *Pool) coolingLocked(account *Account, now time.Time) bool {
	until := effectiveCooldownUntil(account)
	return until.After(now) || (p.recoveryChanged != nil && !until.IsZero())
}

func (p *Pool) selectable(account *Account, now time.Time) bool {
	return account != nil && account.Enabled && !p.coolingLocked(account, now) && account.AccessToken != ""
}

func (account *Account) selectionPenalty(now time.Time) int {
	if account.inFlight > 0 || account.failurePenaltyUntil.After(now) {
		return account.consecutiveFailures
	}
	return 0
}

func (p *Pool) sweepSessionsLocked(now time.Time) {
	for key, pin := range p.sessions {
		if !pin.ExpiresAt.After(now) {
			delete(p.sessions, key)
		}
	}
	p.lastSweep = now
}

func (p *Pool) evictOneSessionLocked() {
	// Map iteration is intentionally used as an O(1) bounded victim selection.
	// Session affinity is an optimization, not correctness state; scanning all
	// pins for an exact oldest victim on every capped insert is too expensive.
	for key := range p.sessions {
		delete(p.sessions, key)
		return
	}
}

// StrategyFillFirst keeps using the first available account of the ordered
// allow-list until it cools down or runs out of quota, then moves on.
const StrategyFillFirst = "fill_first"

// StrategyRoundRobin spreads requests by least-recent use.
const StrategyRoundRobin = "round_robin"

const StrategyLeastUsage = "least_usage"

// Selection restricts and orders account choice for one API key.
type Selection struct {
	// Accounts is an ordered allow-list. Nil is unrestricted; an empty
	// non-nil list does not allow any account.
	Accounts []string
	Strategy string
}

func (s Selection) allows(id string) bool {
	return s.Accounts == nil || slices.Contains(s.Accounts, id)
}

// Acquire atomically selects an account, increments its request counter, and
// pins the session key to it.
func (p *Pool) Acquire(sessionKey string) (AccountSnapshot, error) {
	return p.AcquireWith(sessionKey, Selection{})
}

// candidatesLocked returns selectable accounts in allow-list order when
// restricted, or all selectable accounts otherwise.
func (p *Pool) candidatesLocked(sel Selection, now time.Time, tried map[string]bool) []*Account {
	candidates := make([]*Account, 0, len(p.accounts))
	if sel.Accounts != nil {
		for _, id := range sel.Accounts {
			if account := p.accounts[id]; !tried[id] && p.selectable(account, now) && !slices.Contains(candidates, account) {
				candidates = append(candidates, account)
			}
		}
		return candidates
	}
	for id, account := range p.accounts {
		if !tried[id] && p.selectable(account, now) {
			candidates = append(candidates, account)
		}
	}
	return candidates
}

// AcquireWith is Acquire limited to sel's accounts and using sel's strategy.
func (p *Pool) AcquireWith(sessionKey string, sel Selection) (AccountSnapshot, error) {
	return p.AcquireUntried(sessionKey, sel, nil)
}

func (p *Pool) AcquireUntried(sessionKey string, sel Selection, tried map[string]bool) (AccountSnapshot, error) {
	snapshot, _, err := p.acquire(sessionKey, sel, tried, false)
	return snapshot, err
}

// AcquireInFlight selects an eligible untried account, tracks an active
// in-flight request against it, and returns an idempotent release callback.
func (p *Pool) AcquireInFlight(sessionKey string, sel Selection, tried map[string]bool) (AccountSnapshot, func(), error) {
	return p.acquire(sessionKey, sel, tried, true)
}

func (p *Pool) acquire(sessionKey string, sel Selection, tried map[string]bool, trackInFlight bool) (AccountSnapshot, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if now.Sub(p.lastSweep) >= sessionPinSweepInterval {
		p.sweepSessionsLocked(now)
	}
	var chosen *Account
	if sessionKey != "" {
		if pin, ok := p.sessions[sessionKey]; ok {
			if !pin.ExpiresAt.After(now) || tried[pin.AccountID] {
				delete(p.sessions, sessionKey)
			} else if account := p.accounts[pin.AccountID]; p.selectable(account, now) && sel.allows(account.ID) {
				chosen = account
			} else {
				delete(p.sessions, sessionKey)
			}
		}
	}
	if chosen == nil {
		candidates := p.candidatesLocked(sel, now, tried)
		if len(candidates) == 0 {
			return AccountSnapshot{}, nil, ErrNoAvailableAccounts
		}
		chosen = selectCandidate(candidates, sel, now)
	}
	p.pickSequence++
	chosen.lastPick = p.pickSequence
	chosen.Stats.Requests++
	chosen.LastUsedAt = now
	chosen.Stats.LastUsedAt = now
	var release func()
	if trackInFlight {
		chosen.inFlight++
		chosenID := chosen.ID
		release = sync.OnceFunc(func() {
			p.mu.Lock()
			if account, ok := p.accounts[chosenID]; ok && account.inFlight > 0 {
				account.inFlight--
			}
			p.mu.Unlock()
		})
	} else {
		release = func() {}
	}
	if sessionKey != "" {
		if _, exists := p.sessions[sessionKey]; !exists && len(p.sessions) >= maxSessionPins {
			p.evictOneSessionLocked()
		}
		p.sessions[sessionKey] = SessionPin{AccountID: chosen.ID, ExpiresAt: now.Add(p.sessionTTL)}
	}
	return copyAccount(chosen), release, nil
}

func selectCandidate(candidates []*Account, sel Selection, now time.Time) *Account {
	if len(candidates) == 1 {
		return candidates[0]
	}
	fillFirst := sel.Strategy == StrategyFillFirst
	best := candidates[0]
	eligible := candidates[:1]
	for _, candidate := range candidates[1:] {
		order := cmp.Compare(candidate.selectionPenalty(now), best.selectionPenalty(now))
		if order == 0 && !fillFirst {
			order = cmp.Compare(candidate.inFlight, best.inFlight)
		}
		if order < 0 {
			best = candidate
			eligible = eligible[:0]
		}
		if order <= 0 {
			eligible = append(eligible, candidate)
		}
	}
	if len(eligible) == 1 {
		return eligible[0]
	}
	leastUsage := sel.Strategy == "" || sel.Strategy == StrategyLeastUsage
	var usage []RecentUsage
	compareTokens := true
	if leastUsage {
		slot := usageSlot(now)
		usage = make([]RecentUsage, len(eligible))
		for index, account := range eligible {
			usage[index] = account.recentUsage(slot)
			if usage[index].Completed > 0 && usage[index].Tokens == 0 {
				compareTokens = false
			}
		}
	}
	winner := 0
	for index := 1; index < len(eligible); index++ {
		candidate, current := eligible[index], eligible[winner]
		order := 0
		if leastUsage {
			if compareTokens {
				order = cmp.Compare(usage[index].Tokens, usage[winner].Tokens)
			}
			order = cmp.Or(order, cmp.Compare(usage[index].Completed, usage[winner].Completed))
		}
		if !fillFirst {
			order = cmp.Or(order, candidate.LastUsedAt.Compare(current.LastUsedAt), cmp.Compare(candidate.lastPick, current.lastPick))
		}
		if !fillFirst && !leastUsage {
			order = cmp.Or(order, cmp.Compare(candidate.ID, current.ID))
		} else if sel.Accounts == nil {
			order = cmp.Or(order, candidate.CreatedAt.Compare(current.CreatedAt), cmp.Compare(candidate.ID, current.ID))
		}
		if order < 0 {
			winner = index
		}
	}
	return eligible[winner]
}

func (p *Pool) unpinAccountLocked(accountID string) {
	for key, pin := range p.sessions {
		if pin.AccountID == accountID {
			delete(p.sessions, key)
		}
	}
}

// UnpinSession removes affinity, optionally only for the failing account.
func (p *Pool) UnpinSession(sessionKey string, accountID ...string) {
	if sessionKey == "" {
		return
	}
	p.mu.Lock()
	if len(accountID) == 0 || p.sessions[sessionKey].AccountID == accountID[0] {
		delete(p.sessions, sessionKey)
	}
	p.mu.Unlock()
}

// EarliestEnabledCooldownEnd returns the earliest moment at which an enabled
// credential-bearing account leaves cooldown. ok is false when no enabled
// account is cooling (either because some account is available right now or
// because there are no enabled accounts at all). A non-nil allow-list
// limits the scan to those accounts.
func (p *Pool) EarliestEnabledCooldownEnd(allowed ...string) (time.Time, bool) {
	until, _, cooling := p.CooldownStatus(allowed...)
	return until, cooling
}

func (p *Pool) CooldownStatus(allowed ...string) (time.Time, <-chan struct{}, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := p.now()
	var earliest time.Time
	sel := Selection{Accounts: allowed}
	for _, account := range p.accounts {
		if account == nil || !account.Enabled || account.AccessToken == "" || !sel.allows(account.ID) {
			continue
		}
		until := effectiveCooldownUntil(account)
		if !p.coolingLocked(account, now) {
			return time.Time{}, p.recoveryChanged, false
		}
		if earliest.IsZero() || until.Before(earliest) {
			earliest = until
		}
	}
	return earliest, p.recoveryChanged, !earliest.IsZero()
}

// RecordSuccess marks the most recent upstream interaction successful.
func (p *Pool) RecordSuccess(id string, latency time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return
	}
	account.recordSuccess(latency)
}

func (account *Account) recordSuccess(latency time.Duration) {
	account.Stats.Successes++
	account.Stats.LastError = ""
	account.Stats.LastLatencyMS = latency.Milliseconds()
	account.consecutiveFailures = 0
}

// ConsecutiveFailures returns how many consecutive non-client failures this
// account has suffered since its last successful upstream call.
func (p *Pool) ConsecutiveFailures(id string) int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if account, ok := p.accounts[id]; ok {
		return account.consecutiveFailures
	}
	return 0
}

var (
	jwtLikeSecretPattern    = regexp.MustCompile(`[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	bearerSecretPattern     = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	longOpaqueSecretPattern = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)
)

func redactAccountSecrets(account *Account, message string) string {
	if message == "" || account == nil {
		return message
	}
	secrets := []string{account.AccessToken, account.RefreshToken, account.IDToken, account.WebSessionToken, account.WebSessionCookie}
	if account.Proxy != "" {
		secrets = append(secrets, account.Proxy)
		if proxy, err := egress.Parse(account.Proxy); err == nil && proxy != nil && proxy.Pass != "" {
			secrets = append(secrets, proxy.Pass)
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if secret == account.Proxy {
			message = strings.ReplaceAll(message, secret, egress.Mask(secret))
		} else {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	message = jwtLikeSecretPattern.ReplaceAllString(message, "[redacted]")
	message = bearerSecretPattern.ReplaceAllString(message, "Bearer [redacted]")
	message = longOpaqueSecretPattern.ReplaceAllString(message, "[redacted]")
	return message
}

func sanitizeAccountDiagnostic(account *Account, message string, limit int) string {
	message = redactAccountSecrets(account, strings.TrimSpace(message))
	var clean strings.Builder
	for _, r := range message {
		if r == '\n' || r == '\r' || r == '\t' || r >= 0x20 {
			clean.WriteRune(r)
		}
	}
	message = strings.TrimSpace(clean.String())
	if limit > 0 && len(message) > limit {
		message = message[:limit]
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
	account.Stats.LastError = sanitizeAccountDiagnostic(account, message, 300)
	if category != "client" {
		account.consecutiveFailures++
		now := p.now()
		if !effectiveCooldownUntil(account).After(now) {
			account.failurePenaltyUntil = now.Add(probeFailurePenalty)
		}
	}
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

func (p *Pool) RecordGenerationSuccess(id string, latency time.Duration, inputTokens, outputTokens int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if ok {
		now := p.now()
		account.recordSuccess(latency)
		account.Stats.InputTokens += inputTokens
		account.Stats.OutputTokens += outputTokens
		account.recordRecentUsage(now, inputTokens, outputTokens)
		day := account.rotationToday(now)
		day.Completed++
		day.InputTokens += inputTokens
		day.OutputTokens += outputTokens
		changed := false
		if !account.UpstreamCooldownUntil.IsZero() && !account.UpstreamCooldownUntil.After(now) {
			account.clearUpstreamCooldown()
			changed = true
		}
		if !account.QuotaCooldownUntil.IsZero() && !account.QuotaCooldownUntil.After(now) {
			account.QuotaCooldownUntil = time.Time{}
			account.QuotaCooldownReason = ""
			changed = true
		}
		if changed {
			syncLegacyCooldown(account)
		}
	}
}

// SetCooldown puts an account into cooldown until the specified instant. The
// source "quota" is reserved for web-quota inspection; upstream callers must
// use upstream/auth sources so web quota cannot clear transport failures.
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
	reason = sanitizeAccountDiagnostic(account, reason, 240)
	if source == "quota" || source == "web-quota" {
		if account.QuotaCooldownUntil.After(until) {
			return nil
		}
		account.QuotaCooldownUntil = until
		account.QuotaCooldownReason = reason
	} else {
		if account.UpstreamCooldownUntil.After(until) {
			return nil
		}
		account.UpstreamCooldownUntil = until
		account.UpstreamCooldownReason = reason
		account.UpstreamCooldownCategory = source
		account.UpstreamCooldownEstimated = false
	}
	account.failurePenaltyUntil = time.Time{}
	p.unpinAccountLocked(id)
	syncLegacyCooldown(account)
	account.UpdatedAt = now
	return p.saveLocked()
}

// SetUpstreamCooldown records an upstream failure cooldown with its failure
// category and whether the duration is a local fallback guess (which later
// web-quota calibration may refine).
func (p *Pool) SetUpstreamCooldown(id, category string, until time.Time, reason string, estimated bool) error {
	return p.SetGenerationCooldown(id, category, until, reason, estimated, "")
}

func (p *Pool) SetGenerationCooldown(id, category string, until time.Time, reason string, estimated bool, model string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	now := p.now()
	newRound := category == "quota" && (!account.QuotaRoundActive || !p.coolingLocked(account, now))
	if newRound {
		day := account.rotationToday(now)
		day.Rounds++
		day.LastLimitAt = now
		account.QuotaRoundActive = until.After(now) || p.coolingLocked(account, now)
	}
	if !until.After(now) || (account.UpstreamCooldownUntil.After(until) && (!account.UpstreamCooldownEstimated || estimated)) {
		if newRound {
			return p.saveLocked()
		}
		return nil
	}
	reason = sanitizeAccountDiagnostic(account, reason, 240)
	account.UpstreamCooldownUntil = until
	account.UpstreamCooldownReason = reason
	account.UpstreamCooldownCategory = category
	account.UpstreamCooldownEstimated = estimated
	account.alignQuotaFallback(now)
	if len(model) <= 128 {
		account.CooldownModel = model
	}
	account.failurePenaltyUntil = time.Time{}
	p.unpinAccountLocked(id)
	syncLegacyCooldown(account)
	account.UpdatedAt = now
	return p.saveLocked()
}

// ClearCooldown manually clears both upstream and quota cooldowns and resets
// the account's consecutive failure streak.
func (p *Pool) ClearCooldown(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	account.clearUpstreamCooldown()
	account.QuotaCooldownUntil = time.Time{}
	account.QuotaCooldownReason = ""
	account.consecutiveFailures = 0
	syncLegacyCooldown(account)
	account.UpdatedAt = p.now()
	return p.saveLocked()
}

// ClearNonQuotaCooldown clears an upstream auth/account/transient cooldown
// after a live connectivity check succeeds, without disturbing active quota
// cooldowns.
func (p *Pool) ClearNonQuotaCooldown(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	account.consecutiveFailures = 0
	if account.UpstreamCooldownUntil.IsZero() || account.UpstreamCooldownCategory == "quota" {
		return nil
	}
	account.clearUpstreamCooldown()
	syncLegacyCooldown(account)
	account.UpdatedAt = p.now()
	return p.saveLocked()
}

func (p *Pool) updateQuotaLocked(account *Account, snapshot quota.Snapshot) {
	p.applyQuotaLocked(account, snapshot, p.now(), time.Time{})
}

func (p *Pool) applyQuotaLocked(account *Account, snapshot quota.Snapshot, now, fallbackUntil time.Time) {
	snapshot.RemainingPercent = snapshot.ComputeRemainingPercent()
	account.Quota = cloneQuota(&snapshot)
	if snapshot.IsExhausted() {
		until, ok := snapshot.BlockingReset(now)
		if !ok {
			until = fallbackUntil
			if !until.After(now) {
				until = now.Add(10 * time.Minute)
			}
		}
		account.failurePenaltyUntil = time.Time{}
		account.QuotaCooldownUntil = until
		account.QuotaCooldownReason = "ChatGPT web quota exhausted"
		account.alignQuotaFallback(now)
		p.unpinAccountLocked(account.ID)
	} else if p.recoveryChanged == nil || account.QuotaCooldownUntil.IsZero() {
		account.QuotaCooldownUntil = time.Time{}
		account.QuotaCooldownReason = ""
	}
	syncLegacyCooldown(account)
	account.UpdatedAt = now
}

// UpdateQuota stores a quota snapshot. Healthy quota clears only the
// web-quota cooldown slot and never clears an upstream-originated cooldown.
func (p *Pool) UpdateQuota(id string, snapshot quota.Snapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	p.updateQuotaLocked(account, snapshot)
	return p.saveLocked()
}

// UpdateQuotaIfVersion is UpdateQuota plus a stale-write guard for quota
// fetches that started before the web credential was edited.
func (p *Pool) UpdateQuotaIfVersion(id string, expectedVersion uint64, snapshot quota.Snapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	if account.WebTokenVersion != expectedVersion {
		return ErrWebTokenChanged
	}
	staged := *account
	p.updateQuotaLocked(&staged, snapshot)
	return p.saveAccountLocked(&staged)
}

// CalibrateQuotaIfVersion stores a freshly fetched web-quota snapshot and
// refines an estimated 429 fallback cooldown using authoritative window data:
//   - When the snapshot confirms exhaustion, any guessed quota fallback is
//     replaced by the exact blocking window reset in QuotaCooldownUntil.
//   - When the snapshot shows remaining quota and the active cooldown was only
//     an estimated 429 guess, manual refresh clears it and automatic 429
//     calibration caps it to a short 30-second guard.
//
// Non-quota upstream failures (auth, account, transient) are never cleared.
func (p *Pool) CalibrateQuotaIfVersion(id string, expectedVersion uint64, snapshot quota.Snapshot, manual bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return os.ErrNotExist
	}
	if account.WebTokenVersion != expectedVersion {
		return ErrWebTokenChanged
	}
	staged := *account
	p.updateQuotaLocked(&staged, snapshot)
	now := p.now()
	if staged.UpstreamCooldownCategory == "quota" && staged.UpstreamCooldownEstimated {
		if snapshot.IsExhausted() {
			staged.clearUpstreamCooldown()
		} else if manual && p.recoveryChanged == nil {
			staged.clearUpstreamCooldown()
			staged.consecutiveFailures = 0
		} else if manual {
			staged.UpstreamCooldownUntil = now
		} else if capUntil := now.Add(30 * time.Second); staged.UpstreamCooldownUntil.After(capUntil) {
			staged.UpstreamCooldownUntil = capUntil
			staged.UpstreamCooldownReason = "upstream HTTP 429 (quota, verified available)"
		}
		syncLegacyCooldown(&staged)
	}
	return p.saveAccountLocked(&staged)
}

func mergeLiveWindow(previous, update *quota.RateWindow, now, quotaUntil time.Time) *quota.RateWindow {
	if previous != nil && previous.ResetAt.IsZero() && previous.UsedPercent >= 100 && !quotaUntil.After(now) {
		previous = nil
	}
	if previous != nil && !previous.ResetAt.IsZero() && !previous.ResetAt.After(now) {
		previous = nil
	}
	if update == nil {
		return previous
	}
	merged := *update
	if previous != nil && (merged.LimitWindowSeconds == 0 || previous.LimitWindowSeconds == 0 || merged.LimitWindowSeconds == previous.LimitWindowSeconds) {
		if merged.LimitWindowSeconds == 0 {
			merged.LimitWindowSeconds = previous.LimitWindowSeconds
		}
		if merged.UsedPercentMissing {
			merged.UsedPercent = previous.UsedPercent
		}
		if merged.ResetAt.IsZero() {
			merged.ResetAt, merged.ResetAfterSeconds = previous.ResetAt, previous.ResetAfterSeconds
		}
	}
	merged.UsedPercentMissing = false
	return &merged
}

func validLiveWindow(window *quota.RateWindow, now time.Time) bool {
	return window != nil && window.UsedPercent >= 0 && window.UsedPercent <= 100 &&
		(window.ResetAt.IsZero() || window.ResetAt.After(now))
}

// MergeLiveRateLimits folds live primary/secondary window telemetry observed
// on upstream HTTP headers or SSE rate_limits.updated events into the
// account's quota snapshot and updates quota cooldown immediately if a window
// reaches 100%.
func (p *Pool) MergeLiveRateLimits(id string, primary, secondary *quota.RateWindow, now time.Time) {
	p.MergeGenerationLimits(id, primary, secondary, now, "")
}

func (p *Pool) MergeGenerationLimits(id string, primary, secondary *quota.RateWindow, now time.Time, model string) {
	if !validLiveWindow(primary, now) {
		primary = nil
	}
	if !validLiveWindow(secondary, now) {
		secondary = nil
	}
	if primary == nil && secondary == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return
	}
	if p.mergeLiveRateLimitsLocked(account, primary, secondary, now) {
		if model != "" && len(model) <= 128 && !account.CooldownUntil.IsZero() {
			account.CooldownModel = model
		}
		_ = p.saveLocked()
	}
}

func (p *Pool) mergeLiveRateLimitsLocked(account *Account, primary, secondary *quota.RateWindow, now time.Time) bool {
	var snap quota.Snapshot
	if account.Quota != nil {
		snap = *cloneQuota(account.Quota)
	} else {
		snap.Allowed = true
	}
	snap.PrimaryWindow = mergeLiveWindow(snap.PrimaryWindow, primary, now, account.QuotaCooldownUntil)
	snap.SecondaryWindow = mergeLiveWindow(snap.SecondaryWindow, secondary, now, account.QuotaCooldownUntil)
	exhausted := (snap.PrimaryWindow != nil && snap.PrimaryWindow.UsedPercent >= 100) ||
		(snap.SecondaryWindow != nil && snap.SecondaryWindow.UsedPercent >= 100)
	snap.LimitReached = exhausted
	snap.Allowed = !exhausted
	snap.FetchedAt = now

	wasExhausted := account.QuotaCooldownUntil.After(now)
	var fallbackUntil time.Time
	reportedFull := (primary != nil && primary.UsedPercent >= 100) || (secondary != nil && secondary.UsedPercent >= 100)
	if exhausted && wasExhausted && !reportedFull && account.Quota != nil {
		if _, timed := account.Quota.BlockingReset(now); !timed {
			fallbackUntil = account.QuotaCooldownUntil
		}
	}
	p.applyQuotaLocked(account, snap, now, fallbackUntil)
	if exhausted && account.UpstreamCooldownCategory == "quota" && account.UpstreamCooldownEstimated {
		account.clearUpstreamCooldown()
		syncLegacyCooldown(account)
	}
	return exhausted || wasExhausted
}

// ErrWebTokenChanged means the web credential was edited while a renewal
// was in flight; the renewal result must be discarded.
var ErrWebTokenChanged = errors.New("pool: web token changed during renewal")

// UpdateWebTokenIfVersion atomically stores a renewed web access token (and
// the rotated login cookie when present). Unlike Patch it does not bump
// WebTokenVersion: renewal is not a user edit, so a concurrent quota snapshot
// carrying the same version must still apply.
func (p *Pool) UpdateWebTokenIfVersion(id string, expectedVersion uint64, accessToken, accountID, sessionCookie string) (AccountSnapshot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.accounts[id]
	if !ok {
		return AccountSnapshot{}, os.ErrNotExist
	}
	if account.WebTokenVersion != expectedVersion {
		return AccountSnapshot{}, ErrWebTokenChanged
	}
	staged := *account
	staged.WebSessionToken = accessToken
	if strings.TrimSpace(accountID) != "" {
		staged.WebAccountID = strings.TrimSpace(accountID)
	}
	if strings.TrimSpace(sessionCookie) != "" {
		staged.WebSessionCookie = strings.TrimSpace(sessionCookie)
	}
	staged.UpdatedAt = p.now()
	if err := p.saveAccountLocked(&staged); err != nil {
		return AccountSnapshot{}, err
	}
	return copyAccount(&staged), nil
}

// RefreshFunc exchanges a refresh token for a new token set.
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

// EnsureFreshToken proactively refreshes when now >= expiresAt-margin.
func (p *Pool) EnsureFreshToken(ctx context.Context, id string, margin time.Duration, refresh RefreshFunc) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.mu.RLock()
	snapshot, exists, fresh := p.tokenFreshLockedSnapshot(id, margin)
	p.mu.RUnlock()
	if !exists {
		return "", os.ErrNotExist
	}
	if fresh && snapshot.pendingRotation == nil {
		return snapshot.AccessToken, nil
	}
	return p.refreshSerialized(ctx, snapshot, "", false, margin, refresh)
}

// ForceRefreshToken refreshes after an upstream 401, but only if no competing
// goroutine has already rotated away from failedAccessToken.
func (p *Pool) ForceRefreshToken(ctx context.Context, id, failedAccessToken string, refresh RefreshFunc) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.mu.RLock()
	snapshot, exists, _ := p.tokenFreshLockedSnapshot(id, 0)
	p.mu.RUnlock()
	if !exists {
		return "", os.ErrNotExist
	}
	return p.refreshSerialized(ctx, snapshot, failedAccessToken, true, 0, refresh)
}

func grantFromToken(token oauth.TokenSet, generation uint64, now time.Time) *pendingCredentialGrant {
	expiresAt := token.ExpiresAt
	if expiresAt.IsZero() && token.ExpiresIn > 0 {
		expiresAt = now.Add(time.Duration(token.ExpiresIn) * time.Second)
	}
	return &pendingCredentialGrant{
		AccessToken:      token.AccessToken,
		RefreshToken:     token.RefreshToken,
		IDToken:          token.IDToken,
		Scope:            token.Scope,
		ExpiresAt:        expiresAt,
		Email:            token.Email,
		Subject:          token.Subject,
		Name:             token.Name,
		ChatGPTAccountID: token.ChatGPTAccountID,
		Generation:       generation,
	}
}

func applyRotation(account *Account, grant *pendingCredentialGrant, now time.Time) Account {
	staged := *account
	staged.Quota = cloneQuota(account.Quota)
	staged.AccessToken = grant.AccessToken
	staged.RefreshToken = grant.RefreshToken
	if grant.IDToken != "" {
		staged.IDToken = grant.IDToken
	}
	if grant.Scope != "" {
		staged.Scope = grant.Scope
	}
	staged.TokenExpiresAt = grant.ExpiresAt
	if grant.Email != "" {
		staged.Email = grant.Email
	}
	if grant.Subject != "" {
		staged.Subject = grant.Subject
	}
	if grant.Name != "" {
		staged.Name = grant.Name
	}
	if grant.ChatGPTAccountID != "" {
		staged.ChatGPTAccountID = grant.ChatGPTAccountID
	}
	staged.CredentialGeneration = grant.Generation
	staged.UpdatedAt = now
	staged.pendingRotation = nil
	return staged
}

func (p *Pool) exposeRotation(id string, grant *pendingCredentialGrant) (string, error) {
	p.mu.Lock()
	account, ok := p.accounts[id]
	if !ok {
		p.mu.Unlock()
		return "", os.ErrNotExist
	}
	staged := applyRotation(account, grant, p.now())
	if err := p.saveLockedWithOverrides(map[string]*Account{id: &staged}, nil); err != nil {
		account.pendingRotation = grant
		p.mu.Unlock()
		return "", fmt.Errorf("pool: persist rotated credentials: %w", err)
	}
	committed := staged
	p.accounts[id] = &committed
	p.mu.Unlock()
	return grant.AccessToken, nil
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
	if snapshot.pendingRotation != nil {
		return p.exposeRotation(first.ID, snapshot.pendingRotation)
	}
	if !force && fresh {
		return snapshot.AccessToken, nil
	}
	if force && failedAccessToken != "" && snapshot.AccessToken != "" && snapshot.AccessToken != failedAccessToken {
		return snapshot.AccessToken, nil
	}
	if snapshot.RefreshToken == "" || snapshot.ClientID == "" {
		return "", errors.New("pool: account has no refresh token or issued OAuth client ID")
	}

	// OpenAI may rotate the refresh token exactly once. After the exchange has
	// started, downstream cancellation must not orphan that rotated grant, so
	// the network exchange runs under a bounded service-owned context.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshServiceTimeout)
	token, err := refresh(refreshCtx, snapshot)
	cancel()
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
	if account.CredentialGeneration != snapshot.CredentialGeneration {
		current := account.AccessToken
		p.mu.Unlock()
		if current == "" {
			return "", errors.New("pool: credentials changed during refresh and no access token is available")
		}
		return current, nil
	}
	generation := p.nextCredentialGenerationLocked()
	p.mu.Unlock()
	grant := grantFromToken(token, generation, p.now())
	return p.exposeRotation(first.ID, grant)
}

// PublicAccount is the admin-safe account representation.
type PublicAccount struct {
	ID                     string          `json:"id"`
	Label                  string          `json:"label"`
	Email                  string          `json:"email,omitempty"`
	Subject                string          `json:"sub,omitempty"`
	Name                   string          `json:"name,omitempty"`
	ChatGPTAccountID       string          `json:"chatgptAccountId,omitempty"`
	ClientID               string          `json:"clientId,omitempty"`
	HasAccessToken         bool            `json:"hasAccessToken"`
	AccessTokenHint        string          `json:"accessTokenHint,omitempty"`
	HasRefreshToken        bool            `json:"hasRefreshToken"`
	RefreshTokenHint       string          `json:"refreshTokenHint,omitempty"`
	Scope                  string          `json:"scope,omitempty"`
	TokenExpiresAt         time.Time       `json:"tokenExpiresAt,omitempty"`
	CredentialGeneration   uint64          `json:"credentialGeneration,omitempty"`
	Proxy                  string          `json:"proxy,omitempty"`
	SharedProxy            bool            `json:"sharedProxy,omitempty"`
	HasWebSessionToken     bool            `json:"hasWebSessionToken"`
	HasWebSessionCookie    bool            `json:"hasWebSessionCookie"`
	WebTokenHint           string          `json:"webTokenHint,omitempty"`
	WebTokenExpiresAt      time.Time       `json:"webTokenExpiresAt,omitempty"`
	WebAccountID           string          `json:"webAccountId,omitempty"`
	WebTokenVersion        uint64          `json:"webTokenVersion,omitempty"`
	Enabled                bool            `json:"enabled"`
	CreatedAt              time.Time       `json:"createdAt"`
	UpdatedAt              time.Time       `json:"updatedAt"`
	LastUsedAt             time.Time       `json:"lastUsedAt,omitempty"`
	UpstreamCooldownUntil  time.Time       `json:"upstreamCooldownUntil,omitempty"`
	UpstreamCooldownReason string          `json:"upstreamCooldownReason,omitempty"`
	QuotaCooldownUntil     time.Time       `json:"quotaCooldownUntil,omitempty"`
	QuotaCooldownReason    string          `json:"quotaCooldownReason,omitempty"`
	CooldownUntil          time.Time       `json:"cooldownUntil,omitempty"`
	CooldownSource         string          `json:"cooldownSource,omitempty"`
	CooldownReason         string          `json:"cooldownReason,omitempty"`
	Quota                  *quota.Snapshot `json:"quota,omitempty"`
	Stats                  Stats           `json:"stats"`
	Rotation               RotationSummary `json:"rotation"`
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
	hasWeb := account.WebSessionToken != ""
	var webExpiresAt time.Time
	if hasWeb {
		webExpiresAt = quota.TokenExpiry(account.WebSessionToken)
	}
	return PublicAccount{
		ID:                     account.ID,
		Label:                  account.Label,
		Email:                  account.Email,
		Subject:                account.Subject,
		Name:                   account.Name,
		ChatGPTAccountID:       account.ChatGPTAccountID,
		ClientID:               account.ClientID,
		HasAccessToken:         account.AccessToken != "",
		AccessTokenHint:        secretHint(account.AccessToken),
		HasRefreshToken:        account.RefreshToken != "",
		RefreshTokenHint:       secretHint(account.RefreshToken),
		Scope:                  account.Scope,
		TokenExpiresAt:         account.TokenExpiresAt,
		CredentialGeneration:   account.CredentialGeneration,
		Proxy:                  maskedProxy,
		HasWebSessionToken:     hasWeb,
		HasWebSessionCookie:    account.WebSessionCookie != "",
		WebTokenHint:           secretHint(account.WebSessionToken),
		WebTokenExpiresAt:      webExpiresAt,
		WebAccountID:           account.WebAccountID,
		WebTokenVersion:        account.WebTokenVersion,
		Enabled:                account.Enabled,
		CreatedAt:              account.CreatedAt,
		UpdatedAt:              account.UpdatedAt,
		LastUsedAt:             account.LastUsedAt,
		UpstreamCooldownUntil:  account.UpstreamCooldownUntil,
		UpstreamCooldownReason: account.UpstreamCooldownReason,
		QuotaCooldownUntil:     account.QuotaCooldownUntil,
		QuotaCooldownReason:    account.QuotaCooldownReason,
		CooldownUntil:          account.CooldownUntil,
		CooldownSource:         account.CooldownSource,
		CooldownReason:         account.CooldownReason,
		Quota:                  cloneQuota(account.Quota),
		Stats:                  account.Stats,
		Rotation:               account.RotationSummary(time.Now()),
	}
}

// Export serializes all accounts or the requested IDs. Full backups contain credentials.
func (p *Pool) Export(full bool, ids ...string) ([]byte, error) {
	accounts, err := p.selectAccountsForExport(ids)
	if err != nil {
		return nil, err
	}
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

func (p *Pool) selectAccountsForExport(ids []string) ([]AccountSnapshot, error) {
	if len(ids) == 0 {
		return p.List(), nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	seen := make(map[string]bool, len(ids))
	out := make([]AccountSnapshot, 0, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		account := p.accounts[id]
		if strings.TrimSpace(id) == "" || account == nil {
			return nil, os.ErrNotExist
		}
		seen[id] = true
		out = append(out, copyAccount(account))
	}
	return out, nil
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

// ImportAccounts imports either an array or an object containing an accounts array.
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
			Format   string            `json:"format"`
			Accounts []json.RawMessage `json:"accounts"`
		}
		if err := json.Unmarshal(raw, &object); err != nil {
			return ImportResult{}, errors.New("pool: import must be an account array or an object with accounts")
		}
		if object.Format == tokenFileFormat {
			return ImportResult{}, ErrUseTokenImport
		}
		if object.Accounts == nil {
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
		updated, err := p.mergeImported(account, presence, false)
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

func importedMatchesAccount(account, imported *Account) bool {
	if account == nil || imported == nil {
		return false
	}
	if imported.ID != "" && account.ID == imported.ID {
		return true
	}
	if imported.Subject != "" && account.Subject != "" && account.Subject == imported.Subject {
		return true
	}
	if imported.ChatGPTAccountID != "" && account.ChatGPTAccountID != "" && account.ChatGPTAccountID == imported.ChatGPTAccountID {
		return true
	}
	return imported.Email != "" && account.Email != "" && strings.EqualFold(account.Email, imported.Email)
}

func (p *Pool) findImportTargetIDLocked(imported Account) string {
	if imported.ID != "" {
		if _, ok := p.accounts[imported.ID]; ok {
			return imported.ID
		}
	}
	for _, id := range sortedAccountIDs(p.accounts) {
		if importedMatchesAccount(p.accounts[id], &imported) {
			return id
		}
	}
	return ""
}

func (p *Pool) mergeImported(imported Account, presence map[string]any, keepExisting bool) (bool, error) {
	for {
		p.mu.RLock()
		targetID := p.findImportTargetIDLocked(imported)
		p.mu.RUnlock()
		prospectiveID := targetID
		if prospectiveID == "" {
			prospectiveID = imported.ID
		}
		if prospectiveID == "" {
			var err error
			prospectiveID, err = randomID("acct")
			if err != nil {
				return false, err
			}
		}
		lock := p.refreshLockFor(prospectiveID)
		lock.Lock()
		p.mu.Lock()
		currentTargetID := p.findImportTargetIDLocked(imported)
		if currentTargetID != targetID {
			p.mu.Unlock()
			lock.Unlock()
			continue
		}
		if keepExisting && currentTargetID != "" {
			p.mu.Unlock()
			lock.Unlock()
			return true, nil
		}
		updated, err := p.mergeImportedLocked(imported, presence, currentTargetID, prospectiveID)
		p.mu.Unlock()
		lock.Unlock()
		return updated, err
	}
}

func (p *Pool) mergeImportedLocked(imported Account, presence map[string]any, targetID, prospectiveID string) (bool, error) {
	now := p.now()
	updated := targetID != ""
	var staged Account
	if updated {
		existing := p.accounts[targetID]
		if existing == nil {
			return false, os.ErrNotExist
		}
		staged = *existing
		staged.Quota = cloneQuota(existing.Quota)
	} else {
		staged = Account{ID: prospectiveID, CreatedAt: now, Enabled: true}
		if !imported.CreatedAt.IsZero() {
			staged.CreatedAt = imported.CreatedAt
		}
	}
	if imported.Label != "" {
		staged.Label = imported.Label
	}
	if imported.Email != "" {
		staged.Email = imported.Email
	}
	if imported.Subject != "" {
		staged.Subject = imported.Subject
	}
	if imported.Name != "" {
		staged.Name = imported.Name
	}
	if imported.ChatGPTAccountID != "" {
		staged.ChatGPTAccountID = imported.ChatGPTAccountID
	}
	if hostID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(imported.HostID)), "urn:uuid:"); hostID != "" {
		staged.HostID = hostID
	}
	credentialMutated := false
	if imported.ClientID != "" && staged.ClientID != imported.ClientID {
		staged.ClientID = imported.ClientID
		credentialMutated = true
	}
	if imported.AccessToken != "" && staged.AccessToken != imported.AccessToken {
		staged.AccessToken = imported.AccessToken
		credentialMutated = true
	}
	if imported.RefreshToken != "" && staged.RefreshToken != imported.RefreshToken {
		staged.RefreshToken = imported.RefreshToken
		credentialMutated = true
	}
	if imported.IDToken != "" && staged.IDToken != imported.IDToken {
		staged.IDToken = imported.IDToken
		credentialMutated = true
	}
	if imported.Scope != "" && staged.Scope != imported.Scope {
		staged.Scope = imported.Scope
		credentialMutated = true
	}
	if !imported.TokenExpiresAt.IsZero() && !staged.TokenExpiresAt.Equal(imported.TokenExpiresAt) {
		staged.TokenExpiresAt = imported.TokenExpiresAt
		credentialMutated = true
	}
	if _, present := presence["proxy"]; present && !egress.IsMaskedProxy(imported.Proxy) {
		staged.Proxy = imported.Proxy
	}
	webChanged := false
	if imported.WebSessionToken != "" && staged.WebSessionToken != imported.WebSessionToken {
		staged.WebSessionToken = imported.WebSessionToken
		webChanged = true
	}
	if imported.WebSessionCookie != "" && staged.WebSessionCookie != imported.WebSessionCookie {
		staged.WebSessionCookie = imported.WebSessionCookie
		webChanged = true
	}
	if imported.WebAccountID != "" && staged.WebAccountID != imported.WebAccountID {
		staged.WebAccountID = imported.WebAccountID
		webChanged = true
	}
	if webChanged {
		staged.WebTokenVersion++
	}
	if _, present := presence["enabled"]; present {
		staged.Enabled = imported.Enabled
	}
	if credentialMutated {
		staged.CredentialGeneration = p.nextCredentialGenerationLocked()
		staged.pendingRotation = nil
	}
	staged.UpdatedAt = now
	syncLegacyCooldown(&staged)
	var err error
	if updated {
		err = p.saveLockedWithOverrides(map[string]*Account{staged.ID: &staged}, nil)
	} else {
		err = p.saveLockedWithOverrides(nil, []*Account{&staged})
	}
	if err != nil {
		return false, err
	}
	committed := staged
	p.accounts[committed.ID] = &committed
	return updated, nil
}

// AssignProxies atomically validates and persists proxy assignments before mutating memory.
func (p *Pool) AssignProxies(assignments map[string]string) (int, error) {
	if len(assignments) == 0 {
		return 0, nil
	}
	for _, raw := range assignments {
		if raw == "" {
			continue
		}
		if egress.IsMaskedProxy(raw) {
			return 0, fmt.Errorf("pool: masked proxy display strings are not live credentials")
		}
		if _, err := egress.Parse(raw); err != nil {
			return 0, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	overrides := make(map[string]*Account, len(assignments))
	for id, raw := range assignments {
		account, ok := p.accounts[id]
		if !ok {
			return 0, os.ErrNotExist
		}
		copy := *account
		copy.Proxy = raw
		copy.UpdatedAt = time.Now().UTC()
		overrides[id] = &copy
	}
	if err := p.saveLockedWithOverrides(overrides, nil); err != nil {
		return 0, err
	}
	for id, account := range overrides {
		p.accounts[id] = account
	}
	return len(overrides), nil
}
