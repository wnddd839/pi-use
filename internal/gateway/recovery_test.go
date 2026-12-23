package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

func TestRecoveryProbesBeforeRejoining(test *testing.T) {
	var hits atomic.Int32
	started := make(chan time.Time, 2)
	allowSuccess := make(chan struct{})
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		hit := hits.Add(1)
		if request.URL.Path != "/responses" || request.Header.Get("Authorization") != "Bearer primary" {
			test.Error("probe did not use the original account and generation endpoint")
		}
		if hit == 1 {
			writer.Header().Set("Retry-After-Ms", "100")
			writer.Header().Set("X-Codex-Primary-Used-Percent", "100")
			writer.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if strings.Contains(string(body), "private") || request.Header.Get("session-id") != "" || !strings.Contains(string(body), `"model":"gpt-5"`) {
			test.Error("probe reused request data or changed models")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		switch hit {
		case 2:
			started <- time.Now()
			_, _ = io.WriteString(writer, "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"usage_limit_reached\",\"retry_after_ms\":150}}}\n\n")
		case 3:
			started <- time.Now()
			select {
			case <-allowSuccess:
				_, _ = io.WriteString(writer, finalSSE(simpleResponse("probe", "ok")))
			case <-request.Context().Done():
			}
		default:
			test.Error("duplicate recovery request")
		}
	})
	defer service.Close()
	service.MaxCooldownWait = 0
	primary := addGatewayAccount(test, accounts, "primary@example.com", "primary")
	service.StartCooldownRecovery()
	service.StartCooldownRecovery()
	recorder := httptest.NewRecorder()
	before := time.Now()
	service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"private"}`), SessionID: "private"})
	if recorder.Code != 429 {
		test.Fatalf("initial failure = %d", recorder.Code)
	}
	if snapshot, _ := accounts.Get(primary); !snapshot.CooldownUntil.Equal(snapshot.UpstreamCooldownUntil) {
		test.Fatal("missing window reset must not override an explicit retry time")
	}
	nextProbe := func(earliest time.Time) time.Time {
		test.Helper()
		select {
		case at := <-started:
			if at.Before(earliest) {
				test.Fatalf("early probe %v before %v", at, earliest)
			}
			return at
		case <-time.After(5 * time.Second):
			test.Fatal("no automatic probe")
			return time.Time{}
		}
	}
	first := nextProbe(before.Add(100 * time.Millisecond))
	nextProbe(first.Add(150 * time.Millisecond))
	if _, err := accounts.AcquireWith("", pool.Selection{}); err != pool.ErrNoAvailableAccounts || accounts.Summary().Healthy != 0 {
		test.Fatal("unverified account was selectable")
	}
	close(allowSuccess)
	waitForRecovery(test, accounts, primary)
	if hits.Load() != 3 || accounts.ConsecutiveFailures(primary) != 0 {
		test.Fatalf("hits=%d failures=%d", hits.Load(), accounts.ConsecutiveFailures(primary))
	}
}

func waitForRecovery(test *testing.T, accounts *pool.Pool, id string) {
	test.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		account, ok := accounts.Get(id)
		if ok && account.CooldownUntil.IsZero() && accounts.Summary().Healthy == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	test.Fatal("account never recovered")
}

func TestShortWaitIncludesRecoveryProbe(test *testing.T) {
	var hits atomic.Int32
	service, accounts, _ := newGatewayHarness(test, func(writer http.ResponseWriter, request *http.Request) {
		hit := hits.Add(1)
		if hit == 1 {
			writer.Header().Set("Retry-After-Ms", "60")
			writer.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if hit == 2 {
			time.Sleep(80 * time.Millisecond)
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, finalSSE(simpleResponse(fmt.Sprintf("hit-%d", hit), "ok")))
	})
	defer service.Close()
	addGatewayAccount(test, accounts, "primary@example.com", "primary")
	service.StartCooldownRecovery()
	service.KeepAliveInterval = 20 * time.Millisecond
	recorder := httptest.NewRecorder()
	service.ProxyResponses(test.Context(), recorder, ProxyInput{Body: []byte(`{"model":"gpt-5","input":"hello","stream":true}`)})
	body := recorder.Body.String()
	if recorder.Code != 200 || !strings.Contains(body, "hit-3") || strings.Contains(body, "hit-2") || !strings.Contains(body, ": keep-alive") {
		test.Fatalf("short cooldown recovery = %d %s", recorder.Code, body)
	}
}

func TestRecoveryRestoresOverdueAccountAfterRestart(test *testing.T) {
	path := test.TempDir() + "/state.json"
	past := time.Now().Add(-time.Hour)
	original, err := pool.OpenWithClock(path, time.Hour, func() time.Time { return past })
	if err != nil {
		test.Fatal(err)
	}
	id := addGatewayAccount(test, original, "first@example.com", "primary")
	if err := original.SetGenerationCooldown(id, "quota", past.Add(time.Minute), "quota", false, "gpt-5.4-mini"); err != nil {
		test.Fatal(err)
	}
	if err := original.SetRecoveryModel("custom-probe"); err != nil {
		test.Fatal(err)
	}
	if err := original.SetEnabled(id, false); err != nil {
		test.Fatal(err)
	}
	if err := original.Close(); err != nil {
		test.Fatal(err)
	}
	accounts, err := pool.Open(path)
	if err != nil {
		test.Fatal(err)
	}
	defer func() { _ = accounts.Close() }()
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(request.Body)
		if !strings.Contains(string(body), `"model":"custom-probe"`) {
			test.Error("lost recovery override after restart")
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, finalSSE(simpleResponse("verified", "OK")))
	}))
	defer server.Close()
	service := NewService(accounts, upstream.NewClient(server.URL), nil, 1, time.Minute)
	defer service.Close()
	service.StartCooldownRecovery()
	if next, _ := accounts.NextRecovery(nil); next.ID != "" {
		test.Fatal("scheduled a disabled account")
	}
	if err := accounts.SetEnabled(id, true); err != nil {
		test.Fatal(err)
	}
	waitForRecovery(test, accounts, id)
	if hits.Load() != 1 {
		test.Fatalf("unexpected requests after restart: %d", hits.Load())
	}
}

func TestRecoveryRejectsStaleSuccessAndFullWindow(test *testing.T) {
	now := time.Now().UTC()
	accounts, err := pool.OpenWithClock(test.TempDir()+"/state.json", time.Hour, func() time.Time { return now })
	if err != nil {
		test.Fatal(err)
	}
	id := addGatewayAccount(test, accounts, "primary@example.com", "primary")
	accounts.EnableRecovery()
	if err := accounts.SetUpstreamCooldown(id, "quota", now.Add(time.Minute), "quota", false); err != nil {
		test.Fatal(err)
	}
	now = now.Add(time.Minute)
	previous, _ := accounts.Get(id)
	next := now.Add(time.Hour)
	if err := accounts.SetUpstreamCooldown(id, "quota", next, "updated", false); err != nil {
		test.Fatal(err)
	}
	if err := accounts.FinishRecovery(previous, pool.RecoveryResult{}); err != nil {
		test.Fatal(err)
	}
	current, _ := accounts.Get(id)
	if !current.CooldownUntil.Equal(next) || accounts.Summary().Healthy != 0 {
		test.Fatal("old probe cleared a newer cooldown")
	}
	now = next
	reset := now.Add(30 * time.Minute)
	if err := accounts.FinishRecovery(current, pool.RecoveryResult{Primary: &quota.RateWindow{UsedPercent: 100, ResetAt: reset}}); err != nil {
		test.Fatal(err)
	}
	current, _ = accounts.Get(id)
	if !current.CooldownUntil.Equal(reset) || accounts.Summary().Healthy != 0 {
		test.Fatal("completed response with exhausted quota should reschedule")
	}
}
