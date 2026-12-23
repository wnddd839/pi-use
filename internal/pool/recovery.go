package pool

import (
	"time"

	"pi-codex/internal/quota"
)

func (p *Pool) EnableRecovery() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recoveryChanged != nil {
		return false
	}
	p.recoveryChanged = make(chan struct{})
	return true
}

func (p *Pool) signalRecoveryLocked() {
	if p.recoveryChanged != nil {
		close(p.recoveryChanged)
		p.recoveryChanged = make(chan struct{})
	}
}

func (p *Pool) NextRecovery(active map[string]bool) (AccountSnapshot, <-chan struct{}) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var next *Account
	for id, account := range p.accounts {
		if active[id] || !account.Enabled || account.AccessToken == "" || account.CooldownUntil.IsZero() {
			continue
		}
		if next == nil || account.CooldownUntil.Before(next.CooldownUntil) {
			next = account
		}
	}
	if next == nil {
		return AccountSnapshot{}, p.recoveryChanged
	}
	return copyAccount(next), p.recoveryChanged
}

type RecoveryResult struct {
	RetryAt   time.Time
	Category  string
	Reason    string
	Estimated bool
	Primary   *quota.RateWindow
	Secondary *quota.RateWindow
}

func (account *Account) alignQuotaFallback(now time.Time) {
	if account.UpstreamCooldownCategory != "quota" || account.UpstreamCooldownEstimated ||
		!account.UpstreamCooldownUntil.After(now) || !account.QuotaCooldownUntil.After(now) ||
		account.Quota == nil || !account.Quota.IsExhausted() {
		return
	}
	if _, timed := account.Quota.BlockingReset(now); !timed {
		account.QuotaCooldownUntil = account.UpstreamCooldownUntil
	}
}

func (p *Pool) FinishRecovery(expected AccountSnapshot, result RecoveryResult) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	account := p.accounts[expected.ID]
	now := p.now()
	if account == nil || !account.Enabled || account.AccessToken != expected.AccessToken ||
		account.Proxy != expected.Proxy || account.WebTokenVersion != expected.WebTokenVersion ||
		!account.UpstreamCooldownUntil.Equal(expected.UpstreamCooldownUntil) ||
		!account.QuotaCooldownUntil.Equal(expected.QuotaCooldownUntil) ||
		account.CooldownUntil.IsZero() || account.CooldownUntil.After(now) {
		return nil
	}
	model := account.CooldownModel
	activeRound := account.QuotaRoundActive
	account.clearUpstreamCooldown()
	account.QuotaCooldownUntil = time.Time{}
	account.QuotaCooldownReason = ""
	if result.Primary != nil || result.Secondary != nil || (result.Category == "" && account.Quota != nil && account.Quota.IsExhausted()) {
		p.mergeLiveRateLimitsLocked(account, result.Primary, result.Secondary, now)
	}
	if result.Category != "" {
		account.consecutiveFailures++
		account.UpstreamCooldownUntil = result.RetryAt
		if !result.RetryAt.After(now) {
			account.UpstreamCooldownUntil = now.Add(time.Minute)
		}
		account.UpstreamCooldownReason = sanitizeAccountDiagnostic(account, result.Reason, 240)
		account.UpstreamCooldownCategory = result.Category
		account.UpstreamCooldownEstimated = result.Estimated
		if result.Estimated && result.Category == "quota" && account.QuotaCooldownUntil.After(now) {
			account.clearUpstreamCooldown()
		}
		account.alignQuotaFallback(now)
	} else if account.QuotaCooldownUntil.IsZero() {
		account.consecutiveFailures = 0
		account.Stats.LastError = ""
	}
	account.failurePenaltyUntil = time.Time{}
	account.CooldownModel = model
	account.QuotaRoundActive = activeRound
	syncLegacyCooldown(account)
	account.UpdatedAt = now
	return p.saveLocked()
}
