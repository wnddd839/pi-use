package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSanitizeResponsesPayload(t *testing.T) {
	input := []byte(`{
		"model":"gpt-5","stream":false,"store":true,"temperature":0.2,"max_output_tokens":100,
		"prompt_cache_retention":"24h","prompt_cache_options":{},"instructions":"keep",
		"input":[{"type":"message","role":"user"},{"type":"configuration_update"},{"type":"message","role":"assistant"}]
	}`)
	out, err := SanitizeResponsesPayload(input)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(out, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["stream"] != true || payload["store"] != false {
		t.Fatalf("stream/store not forced: %+v", payload)
	}
	for _, field := range []string{"temperature", "max_output_tokens", "prompt_cache_retention", "prompt_cache_options"} {
		if _, present := payload[field]; present {
			t.Fatalf("unsupported field %q survived", field)
		}
	}
	if payload["instructions"] != "keep" {
		t.Fatal("supported instructions field was not preserved")
	}
	items := payload["input"].([]any)
	if len(items) != 2 {
		t.Fatalf("configuration_update was not stripped: %+v", items)
	}
}

func TestSanitizePreservesLargeIntegerLiteralVerbatim(t *testing.T) {
	input := []byte(`{"model":"gpt-5","large":9007199254740993,"input":[{"type":"configuration_update","large":9007199254740993},{"type":"message","large":9007199254740993}],"temperature":1}`)
	out, err := SanitizeResponsesPayload(input)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "9007199254740993") {
		t.Fatalf("large integer lost precision: %s", text)
	}
	if strings.Contains(text, "9007199254740992") {
		t.Fatalf("large integer rounded: %s", text)
	}
	if strings.Contains(text, "configuration_update") || strings.Contains(text, "temperature") {
		t.Fatalf("unsupported items/fields not removed: %s", text)
	}
}

func TestResponsesHeadersAndBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/responses" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer access-token" {
			t.Errorf("authorization header missing")
		}
		if r.Header.Get("Accept") != "text/event-stream" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("responses headers incorrect: %+v", r.Header)
		}
		if r.Header.Get("OpenAI-Organization") != "" || r.Header.Get("OpenAI-Project") != "" {
			t.Errorf("forbidden organization/project headers sent")
		}
		if r.Header.Get("session-id") != "session-1" || r.Header.Get("x-client-request-id") != "request-1" {
			t.Errorf("session affinity headers missing")
		}
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("invalid upstream JSON: %v", err)
		}
		if payload["stream"] != true || payload["store"] != false {
			t.Errorf("payload not sanitized: %+v", payload)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n"))
	}))
	defer server.Close()
	client := NewClient(server.URL)
	response, err := client.Responses(context.Background(), Request{
		AccessToken: "access-token", SessionID: "session-1", ClientRequestID: "request-1", Payload: []byte(`{"model":"gpt-5","input":"hello","store":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
}

func TestClassifyHTTPAndCooldowns(t *testing.T) {
	quotaBody := []byte(`{"error":{"code":"subscription_sharing_usage_limit_exceeded","reset_at":"` + time.Now().Add(20*time.Minute).UTC().Format(time.RFC3339) + `"}}`)
	quotaErr := ClassifyHTTP(http.StatusTooManyRequests, quotaBody, http.Header{"Retry-After": []string{"900"}})
	if quotaErr.Kind != KindQuota {
		t.Fatalf("quota classification = %s", quotaErr.Kind)
	}
	if quotaErr.RetryAfter < 14*time.Minute {
		t.Fatalf("Retry-After was not parsed: %s", quotaErr.RetryAfter)
	}
	if got := quotaErr.CooldownUntil(time.Now()); time.Until(got) < 14*time.Minute {
		t.Fatalf("quota cooldown too short: %s", got)
	}
	if got := ClassifyHTTP(401, nil, nil).Kind; got != KindAuth {
		t.Fatalf("401 classification = %s", got)
	}
	if got := ClassifyHTTP(503, []byte(`{"error":{"code":"subscription_sharing_usage_unavailable"}}`), nil).Kind; got != KindTransient {
		t.Fatalf("unavailable classification = %s", got)
	}
	if got := ClassifyHTTP(400, []byte(`{"error":"bad request"}`), nil).Kind; got != KindClient {
		t.Fatalf("400 classification = %s", got)
	}
	if transport := TransportError(io.ErrUnexpectedEOF); transport.Kind != KindTransient {
		t.Fatalf("transport classification = %s", transport.Kind)
	}
}

func TestResponsesHeaderTimeoutAllowsSlowStarts(test *testing.T) {
	transport, err := NewClient("https://example.com").transportFor("")
	if err != nil {
		test.Fatal(err)
	}
	if transport.ResponseHeaderTimeout != 120*time.Second {
		test.Fatalf("response header timeout=%s", transport.ResponseHeaderTimeout)
	}
}

func TestQuotaSignalsWithoutHTTP429(test *testing.T) {
	for _, sample := range []struct {
		status int
		body   string
		want   ErrorKind
	}{
		{400, `{"error":{"type":"usage_limit_reached","message":"Try again later"}}`, KindQuota},
		{402, `{"error":{"code":"insufficient_quota"}}`, KindQuota},
		{403, `{"error":{"code":"rate_limit_exceeded"}}`, KindQuota},
		{403, `{"detail":"The ChatGPT user has reached their Subscription Sharing usage limit."}`, KindQuota},
		{400, `{"error":{"type":"invalid_request_error","message":"Unknown parameter: quota","param":"usage_limit_reached"}}`, KindClient},
		{400, `{"error":{"code":"context_length_exceeded","message":"Maximum context length exceeded"}}`, KindClient},
		{403, `{"detail":"policy denied"}`, KindAccount},
	} {
		if got := ClassifyHTTP(sample.status, []byte(sample.body), nil); got.Kind != sample.want || got.StatusCode != sample.status || string(got.Body) != sample.body {
			test.Errorf("HTTP %d %s classified as %s, want %s with original response", sample.status, sample.body, got.Kind, sample.want)
		}
	}
}

func TestInBandQuotaStatusAndReset(test *testing.T) {
	for _, payload := range []string{
		`{"type":"error","status":429,"error":{"message":"Try again later","resets_at":2000000000}}`,
		`{"type":"error","message":"The ChatGPT user has reached their Subscription Sharing usage limit.","resets_at":2000000000}`,
		`{"type":"error","error":{"message":"You've hit your usage limit.","resets_at":2000000000}}`,
	} {
		failure := InBandError("error", []byte(payload))
		if failure.Kind != KindQuota || failure.StatusCode != http.StatusTooManyRequests || failure.ResetAt.Unix() != 2000000000 {
			test.Errorf("%s classified as %s HTTP %d reset=%v", payload, failure.Kind, failure.StatusCode, failure.ResetAt)
		}
	}
}

func TestStructuredUpstreamErrors(test *testing.T) {
	for _, sample := range []struct {
		status int
		body   string
		kind   ErrorKind
	}{
		{403, `{"detail":{"code":"usage_limit_reached"}}`, KindQuota},
		{400, `{"detail":{"error":{"type":"insufficient_quota"}}}`, KindQuota},
		{403, `{"error":{"code":"account_deactivated"}}`, KindAccount},
		{403, `{"error":{"type":"permission_denied_error"}}`, KindAccount},
		{403, `{"error":{"code":"content_policy_violation"}}`, KindClient},
		{400, `{"error":{"type":"invalid_request_error","code":"invalid_value","message":"unauthorized authentication parameter"}}`, KindClient},
	} {
		payload := []byte(sample.body)
		if got := ClassifyHTTP(sample.status, payload, nil); got.Kind != sample.kind {
			test.Errorf("HTTP %s got %s, want %s", payload, got.Kind, sample.kind)
		}
		if got := InBandError("error", payload); got.Kind != sample.kind {
			test.Errorf("SSE %s got %s, want %s", payload, got.Kind, sample.kind)
		}
	}
}

func TestUpstreamResetWindows(test *testing.T) {
	now := time.Now().Truncate(time.Second)
	first := now.Add(time.Hour)
	later := now.Add(24 * time.Hour)
	body := []byte(`{"error":{"windows":[{"reset_at":0},{"reset_at":-1},{"reset_at":1},{"resets_at":` + strconv.FormatInt(later.Unix(), 10) + `},{"reset_at":` + strconv.FormatInt(first.UnixMilli(), 10) + `}]}}`)
	for _, failure := range []*Error{ClassifyHTTP(429, body, nil), InBandError("error", body)} {
		if !failure.ResetAt.Equal(first) {
			test.Errorf("reset=%v, want earliest future window %v", failure.ResetAt, first)
		}
	}
	for _, key := range []string{"resets_in_seconds", "reset_after_seconds", "retry_after"} {
		payload := []byte(`{"error":{"code":"usage_limit_reached","` + key + `":"42"}}`)
		for _, failure := range []*Error{ClassifyHTTP(429, payload, nil), InBandError("error", payload)} {
			if got := failure.CooldownUntil(now).Sub(now); got != 42*time.Second {
				test.Errorf("%s cooldown=%v, want 42s", key, got)
			}
		}
		failure := ClassifyHTTP(429, payload, http.Header{"Retry-After": {"60"}})
		if got := failure.CooldownUntil(now).Sub(now); got != time.Minute {
			test.Errorf("%s overrode longer Retry-After: %v", key, got)
		}
	}
}

func TestSSEScannerHandlesHugeLinesMultilineAndEOF(t *testing.T) {
	huge := strings.Repeat("x", 128*1024)
	stream := "event: response.output_text.delta\ndata: {\"delta\":\"" + huge + "\"}\n\n" +
		"event: response.output_text.done\ndata: {\"part1\":\ndata: \"part2\"}\n\n" +
		"event: response.completed\ndata: {\"done\":true}"
	scanner := NewSSEScanner(strings.NewReader(stream))
	first, err := scanner.Next()
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != "response.output_text.delta" || len(first.Data) < 128*1024 {
		t.Fatalf("huge event not intact: name=%q len=%d", first.Name, len(first.Data))
	}
	second, err := scanner.Next()
	if err != nil {
		t.Fatal(err)
	}
	if second.Data != "{\"part1\":\n\"part2\"}" {
		t.Fatalf("multiline data incorrect: %q", second.Data)
	}
	third, err := scanner.Next()
	if err != nil {
		t.Fatal(err)
	}
	if third.Name != "response.completed" {
		t.Fatalf("final event missing: %+v", third)
	}
	if _, err := scanner.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestServerSuppliedShortRetryAfterOverridesDefaultCooldown(t *testing.T) {
	err := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"error":"rate limited"}`), http.Header{"Retry-After": []string{"2"}})
	now := time.Now()
	until := err.CooldownUntil(now)
	if delta := until.Sub(now); delta < time.Second || delta > 3*time.Second {
		t.Fatalf("Retry-After cooldown delta=%s, want about 2s", delta)
	}
}

func TestCooldownPreservesAbsoluteDeadline(test *testing.T) {
	reset := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	body := []byte(`{"error":{"code":"usage_limit_reached","reset_at":"` + reset.Format(time.RFC3339) + `","resets_in_seconds":30}}`)
	for _, failure := range []*Error{
		ClassifyHTTP(http.StatusTooManyRequests, nil, http.Header{"Retry-After": {reset.Format(http.TimeFormat)}}),
		ClassifyHTTP(http.StatusTooManyRequests, body, nil),
		InBandError("error", body),
	} {
		if got := failure.CooldownUntil(time.Now().Add(5 * time.Second)); !got.Equal(reset) {
			test.Errorf("deadline drifted to %v, want %v", got, reset)
		}
	}
}

func TestUpstreamResetAtAcceptsNumericString(t *testing.T) {
	reset := time.Now().Add(5 * time.Minute).Unix()
	body := []byte(`{"error":{"reset_at":"` + strconv.FormatInt(reset, 10) + `"}}`)
	parsed := ClassifyHTTP(http.StatusTooManyRequests, body, nil).ResetAt
	if parsed.Unix() != reset {
		t.Fatalf("reset_at = %d, want %d", parsed.Unix(), reset)
	}
}

func TestClassifyHTTPHeaderAndMessageCooldownHints(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Retry-After-Ms header
	msErr := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"error":{"message":"burst"}}`), http.Header{
		"Retry-After-Ms": []string{"2500"},
	})
	if !msErr.HasServerCooldownHint() || msErr.RetryAfter != 2500*time.Millisecond || msErr.HintSource != "retry-after-ms" {
		t.Fatalf("Retry-After-Ms parsed as retryAfter=%v source=%q", msErr.RetryAfter, msErr.HintSource)
	}

	// OpenAI x-ratelimit-reset-* duration headers take the longest active window
	rlErr := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), http.Header{
		"X-Ratelimit-Reset-Requests": []string{"1m30s"},
		"X-Ratelimit-Reset-Tokens":   []string{"45s"},
	})
	if !rlErr.HasServerCooldownHint() || rlErr.RetryAfter != 90*time.Second || rlErr.HintSource != "x-ratelimit" {
		t.Fatalf("x-ratelimit parsed as retryAfter=%v source=%q", rlErr.RetryAfter, rlErr.HintSource)
	}

	// x-codex-* headers: exhausted 7d window beats shorter healthy 5h window
	reset7d := now.Add(72 * time.Hour)
	codexErr := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"error":{"code":"usage_limit_reached"}}`), http.Header{
		"X-Codex-Primary-Used-Percent":        []string{"25"},
		"X-Codex-Primary-Reset-After-Seconds": []string{"300"},
		"X-Codex-Secondary-Used-Percent":      []string{"100"},
		"X-Codex-Secondary-Reset-At":          []string{strconv.FormatInt(reset7d.Unix(), 10)},
	})
	if !codexErr.HasServerCooldownHint() || codexErr.HintSource != "x-codex" || !codexErr.ResetAt.Equal(reset7d) {
		t.Fatalf("x-codex headers parsed as reset=%v source=%q, want %v", codexErr.ResetAt, codexErr.HintSource, reset7d)
	}

	// JSON multi-window body: exhausted secondary window overrides healthy primary window
	reset2h := now.Add(2 * time.Hour)
	body := []byte(`{"error":{"code":"usage_limit_reached","rate_limit":{"primary_window":{"used_percent":30,"reset_at":` +
		strconv.FormatInt(reset2h.Unix(), 10) + `},"secondary_window":{"used_percent":100,"reset_at":` +
		strconv.FormatInt(reset7d.Unix(), 10) + `}}}}`)
	jsonErr := ClassifyHTTP(http.StatusTooManyRequests, body, nil)
	if !jsonErr.HasServerCooldownHint() || !jsonErr.ResetAt.Equal(reset7d) || !jsonErr.UsageLimit {
		t.Fatalf("JSON exhausted window parsed as reset=%v usageLimit=%v, want %v/true", jsonErr.ResetAt, jsonErr.UsageLimit, reset7d)
	}

	// Natural-language message fallback
	msgErr := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"error":{"message":"Rate limit reached. Please try again in 3m 20s."}}`), nil)
	if !msgErr.HasServerCooldownHint() || msgErr.RetryAfter != 200*time.Second || msgErr.HintSource != "message" {
		t.Fatalf("message fallback parsed as retryAfter=%v source=%q", msgErr.RetryAfter, msgErr.HintSource)
	}

	// Per-account sharing unavailability and proxy transport errors isolate as KindAccount
	if got := ClassifyHTTP(http.StatusForbidden, []byte(`{"error":{"code":"subscription_sharing_user_unavailable"}}`), nil).Kind; got != KindAccount {
		t.Fatalf("subscription_sharing_user_unavailable kind = %s, want account", got)
	}
	proxyErr := TransportErrorFor(errors.New("egress: connect proxy 127.0.0.1:1080: connection refused"), true)
	if proxyErr.Kind != KindAccount || !strings.Contains(proxyErr.Diagnostic(), "proxy") {
		t.Fatalf("proxy transport error classified as kind=%s diag=%q", proxyErr.Kind, proxyErr.Diagnostic())
	}
	directErr := TransportErrorFor(errors.New("connection reset by peer"), false)
	if directErr.Kind != KindTransient {
		t.Fatalf("direct transport error classified as %s, want transient", directErr.Kind)
	}

	// 200 OK returning JSON error instead of SSE is classified instead of parsed as SSE
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"error":{"code":"usage_limit_reached","retry_after":30}}`))
	}))
	defer server.Close()
	client := NewClient(server.URL)
	resp, err := client.Responses(t.Context(), Request{AccessToken: "tok", Payload: []byte(`{"model":"gpt-5","input":"hi"}`)})
	if resp != nil {
		_ = resp.Body.Close()
		t.Fatal("expected JSON error response to fail instead of returning SSE response")
	}
	uErr, ok := errors.AsType[*Error](err)
	if !ok || uErr.Kind != KindQuota || uErr.RetryAfter != 30*time.Second {
		t.Fatalf("200 JSON error classified as %v", err)
	}
}

func TestHealthyWindowsDoNotExtendRetryAfter(test *testing.T) {
	now := time.Now()
	for _, sample := range []struct {
		name   string
		body   string
		header http.Header
	}{
		{"codex", `{}`, http.Header{"X-Codex-Primary-Used-Percent": {"25"}, "X-Codex-Primary-Reset-After-Seconds": {"14400"}}},
		{"tokens", `{}`, http.Header{"X-Ratelimit-Remaining-Tokens": {"500"}, "X-Ratelimit-Reset-Tokens": {"4h"}}},
		{"JSON relative", `{"error":{"primary":{"used_percent":25,"reset_after_seconds":14400}}}`, http.Header{}},
		{"JSON absolute", `{"error":{"secondary":{"used_percent":"0","reset_at":` + strconv.FormatInt(now.Add(4*time.Hour).Unix(), 10) + `}}}`, http.Header{}},
	} {
		sample.header.Set("Retry-After", "2")
		failure := ClassifyHTTP(http.StatusTooManyRequests, []byte(sample.body), sample.header)
		if delay := failure.CooldownUntil(now).Sub(now); delay != 2*time.Second {
			test.Errorf("%s: cooldown=%v, want 2s", sample.name, delay)
		}
	}
	full := ClassifyHTTP(http.StatusTooManyRequests, []byte(`{"primary":{"used_percent":100,"resets_in_seconds":600}}`), http.Header{"Retry-After": {"2"}})
	if delay := full.CooldownUntil(now).Sub(now); delay != 10*time.Minute {
		test.Fatalf("full window cooldown=%v, want 10m", delay)
	}
}

func TestInvalidLivePercentIsIgnored(test *testing.T) {
	now := time.Now()
	for _, value := range []string{`"NaN"`, `"+Inf"`, `"-Inf"`, `"1e400"`, `"bad"`, `-1`, `100.1`, `false`, `null`, `{}`} {
		if update := ParseRateLimitEvent([]byte(`{"primary":{"used_percent":`+value+`}}`), now); update != nil {
			test.Errorf("SSE accepted invalid used_percent %s", value)
		}
		header := http.Header{"X-Codex-Primary-Used-Percent": {strings.Trim(value, `"`)}}
		if update := ParseRateLimitHeaders(header, now); update != nil {
			test.Errorf("header accepted invalid used_percent %s", value)
		}
	}
	update := ParseRateLimitEvent([]byte(`{"primary":{"used_percent":"0"},"secondary":{"used_percent":"invalid"}}`), now)
	if update == nil || update.Primary == nil || !update.Primary.HasUsedPercent || update.Primary.UsedPercent != 0 || update.Secondary != nil {
		test.Fatalf("valid zero and invalid window not distinguished: %+v", update)
	}
}

func TestParseRateLimitHeadersAndEvent(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reset5h := now.Add(4 * time.Hour)
	reset7d := now.Add(120 * time.Hour)

	fromHeaders := ParseRateLimitHeaders(http.Header{
		"X-Codex-Primary-Used-Percent":     []string{"65"},
		"X-Codex-Primary-Window-Minutes":   []string{"300"},
		"X-Codex-Primary-Reset-At":         []string{strconv.FormatInt(reset5h.Unix(), 10)},
		"X-Codex-Secondary-Used-Percent":   []string{"100"},
		"X-Codex-Secondary-Window-Minutes": []string{"10080"},
		"X-Codex-Secondary-Reset-At":       []string{strconv.FormatInt(reset7d.Unix(), 10)},
	}, now)
	if fromHeaders == nil || fromHeaders.Primary == nil || fromHeaders.Secondary == nil {
		t.Fatalf("ParseRateLimitHeaders returned incomplete update: %+v", fromHeaders)
	}
	if fromHeaders.Primary.UsedPercent != 65 || fromHeaders.Primary.LimitWindowSeconds != 18000 || !fromHeaders.Primary.ResetAt.Equal(reset5h) {
		t.Fatalf("unexpected primary header window: %+v", fromHeaders.Primary)
	}
	if fromHeaders.Secondary.UsedPercent != 100 || fromHeaders.Secondary.LimitWindowSeconds != 604800 || !fromHeaders.Secondary.ResetAt.Equal(reset7d) {
		t.Fatalf("unexpected secondary header window: %+v", fromHeaders.Secondary)
	}

	eventPayload := []byte(`{"type":"rate_limits.updated","rate_limits":{"primary":{"used_percent":40,"window_minutes":300,"resets_at":` +
		strconv.FormatInt(reset5h.Unix(), 10) + `},"secondary":{"used_percent":100,"window_minutes":10080,"resets_at":` +
		strconv.FormatInt(reset7d.Unix(), 10) + `}}}`)
	fromEvent := ParseRateLimitEvent(eventPayload, now)
	if fromEvent == nil || fromEvent.Primary == nil || fromEvent.Secondary == nil {
		t.Fatalf("ParseRateLimitEvent returned incomplete update: %+v", fromEvent)
	}
	if fromEvent.Primary.UsedPercent != 40 || fromEvent.Primary.LimitWindowSeconds != 18000 || fromEvent.Secondary.UsedPercent != 100 || !fromEvent.Secondary.ResetAt.Equal(reset7d) {
		t.Fatalf("unexpected event windows: primary=%+v secondary=%+v", fromEvent.Primary, fromEvent.Secondary)
	}
}
