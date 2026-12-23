package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"pi-codex/internal/pool"
	"pi-codex/internal/upstream"
)

func (s *Service) StartCooldownRecovery() {
	s.quotaSyncMu.Lock()
	defer s.quotaSyncMu.Unlock()
	if s.quotaSyncClosed || !s.Pool.EnableRecovery() {
		return
	}
	s.quotaSyncWG.Go(func() { s.runRecovery(s.quotaSyncCtx) })
}

func (s *Service) runRecovery(ctx context.Context) {
	const parallelism = 4
	var workers sync.WaitGroup
	defer workers.Wait()
	active := make(map[string]bool)
	finished := make(chan string, parallelism)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for ctx.Err() == nil {
		var wake <-chan time.Time
		var changed <-chan struct{}
		if len(active) < parallelism {
			account, updates := s.Pool.NextRecovery(active)
			changed = updates
			if account.ID != "" {
				delay := account.CooldownUntil.Sub(s.now())
				if delay <= 0 {
					active[account.ID] = true
					workers.Go(func() {
						s.probeRecovery(ctx, account)
						finished <- account.ID
					})
					continue
				}
				timer.Reset(delay)
				wake = timer.C
			}
		}
		select {
		case <-ctx.Done():
			return
		case id := <-finished:
			delete(active, id)
		case <-changed:
		case <-wake:
		}
	}
}

func (s *Service) probeRecovery(parent context.Context, account pool.AccountSnapshot) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	model := account.CooldownModel
	if model == "" {
		model = "gpt-5.4-mini"
	}
	payload, _ := json.Marshal(map[string]string{"model": model, "input": "Reply OK only."})
	request := upstream.Request{Proxy: account.Proxy, Payload: payload}
	var limits *upstream.RateLimitUpdate
	var failure error
	for {
		current, exists := s.Pool.Get(account.ID)
		if !exists || !current.Enabled || current.Proxy != account.Proxy || current.AccessToken != account.AccessToken ||
			!current.CooldownUntil.Equal(account.CooldownUntil) || current.CooldownUntil.After(s.now()) {
			return
		}
		opened := s.openResponse(ctx, account.ID, request, &streamWriter{})
		if opened.token != "" {
			account.AccessToken = opened.token
		}
		failure = opened.err
		if failure == nil {
			limits = upstream.ParseRateLimitHeaders(opened.response.Header, s.now())
			outcome, err := AggregateResponsesStream(ctx, opened.response.Body)
			limits = mergeRateLimits(limits, outcome.RateLimit, s.now())
			switch {
			case err != nil:
				failure = err
			case outcome.Failure != nil:
				failure = outcome.Failure
			case outcome.TerminalType != "response.completed" || outcome.Response["error"] != nil ||
				(outcome.Response["status"] != nil && outcome.Response["status"] != "completed"):
				failure = errors.New("incomplete recovery probe")
			}
		}
		if request.AccessToken != "" || opened.token == "" || !upstream.IsKind(failure, upstream.KindAuth) || ctx.Err() != nil {
			break
		}
		request.AccessToken = opened.token
	}
	if parent.Err() != nil {
		return
	}
	var result pool.RecoveryResult
	if failure != nil {
		classified := classifyUnexpected(failure)
		limits = mergeRateLimits(limits, upstream.ParseRateLimitHeaders(classified.Header, s.now()), s.now())
		result.Category = string(classified.Kind)
		result.RetryAt, result.Reason, result.Estimated = s.failureCooldown(account.ID, classified, s.now(), s.Pool.ConsecutiveFailures(account.ID)+1)
	}
	if limits != nil {
		result.Primary, result.Secondary = quotaWindow(limits.Primary), quotaWindow(limits.Secondary)
	}
	if err := s.Pool.FinishRecovery(account, result); err != nil {
		log.Printf("pi-codex: cannot persist recovery for %s: %v", account.ID, err)
	}
}
