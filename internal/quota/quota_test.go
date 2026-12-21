package quota

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestParseWebTokenInputRawAndSessionJSON(t *testing.T) {
	raw := "aaa.bbb.ccc"
	token, err := ParseWebTokenInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != raw || token.AccountID != "" {
		t.Fatalf("unexpected raw parse: %+v", token)
	}
	sessionJSON := `{"accessToken":"jwt.token.value","account":{"id":"acct-1"},"user":{"id":"user-1","email":"u@example.com"}}`
	token, err = ParseWebTokenInput(sessionJSON)
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "jwt.token.value" || token.AccountID != "acct-1" || token.UserID != "user-1" || token.Email != "u@example.com" {
		t.Fatalf("unexpected session parse: %+v", token)
	}
	if _, err := ParseWebTokenInput("not-a-jwt"); err == nil {
		t.Fatal("expected malformed raw token error")
	}
}

func TestParseWebTokenInputSessionCookieExtraction(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantToken string
		wantST    string
	}{
		{
			name:      "session JSON with sessionToken",
			input:     `{"accessToken":"jwt.token.value","sessionToken":"st-json","account":{"id":"acct-1"}}`,
			wantToken: "jwt.token.value",
			wantST:    "st-json",
		},
		{
			name:   "cookie header",
			input:  "cookie: __Secure-next-auth.session-token=st-single; oai-did=x",
			wantST: "st-single",
		},
		{
			name:   "named cookie with three segments",
			input:  "__Secure-next-auth.session-token=aaa.bbb.ccc",
			wantST: "aaa.bbb.ccc",
		},
		{
			name:   "chunked cookie out of order",
			input:  "cookie: __Secure-next-auth.session-token.1=unk; __Secure-next-auth.session-token.0=st-ch",
			wantST: "st-chunk",
		},
		{
			name:   "windows cmd curl",
			input:  `curl -b ^"__Secure-next-auth.session-token=abc.def^" https://chatgpt.com/`,
			wantST: "abc.def",
		},
		{
			name:   "bare 5-part jwe",
			input:  "eyJhbGciOiJkaXIifQ..aXY.CGNpcGhlcg.dGFn",
			wantST: "eyJhbGciOiJkaXIifQ..aXY.CGNpcGhlcg.dGFn",
		},
		{
			name:      "bearer curl with cookie yields both",
			input:     "curl 'https://chatgpt.com/backend-api/wham/usage' -H 'authorization: Bearer aaa.bbb.ccc' -b '__Secure-next-auth.session-token=st-both'",
			wantToken: "aaa.bbb.ccc",
			wantST:    "st-both",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := ParseWebTokenInput(tc.input)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			if token.AccessToken != tc.wantToken || token.SessionToken != tc.wantST {
				t.Fatalf("got access=%q st=%q, want access=%q st=%q", token.AccessToken, token.SessionToken, tc.wantToken, tc.wantST)
			}
		})
	}
}

func TestIncompleteCookieChunksCannotReplaceBinding(t *testing.T) {
	const partial = "__Secure-next-auth.session-token.1=tail"
	if _, err := ParseWebTokenInput(partial); err == nil {
		t.Fatal("accepted a cookie without its first chunk")
	}
	response := &http.Response{Header: http.Header{"Set-Cookie": {partial}}}
	if rotatedSessionToken("", response, "original") != "original" {
		t.Fatal("partial rotation replaced the working cookie")
	}
}

func TestFetchHeadersAndNestedUsageJSON(t *testing.T) {
	reset := time.Now().Add(20 * time.Minute).UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer web-token" {
			t.Errorf("missing bearer token")
		}
		if r.Header.Get("ChatGPT-Account-Id") != "acct-1" {
			t.Errorf("missing account header: %q", r.Header.Get("ChatGPT-Account-Id"))
		}
		if r.Header.Get("Referer") != "https://chatgpt.com/settings/usage" || r.Header.Get("Origin") != "https://chatgpt.com" {
			t.Errorf("browser context headers missing")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type":  "plus",
			"email":      "u@example.com",
			"account_id": "acct-1",
			"rate_limit": map[string]any{
				"allowed": true, "limit_reached": false,
				"primary_window":   map[string]any{"used_percent": 40, "limit_window_seconds": 10800, "reset_after_seconds": 1200, "reset_at": reset.Format(time.RFC3339)},
				"secondary_window": map[string]any{"used_percent": 25, "limit_window_seconds": 604800, "reset_after_seconds": 2000, "reset_at": reset.Add(time.Hour).Format(time.RFC3339)},
			},
			"additional_rate_limits": []any{},
			"credits":                map[string]any{"has_credits": true, "unlimited": false, "overage_limit_reached": false, "balance": 12.5},
		})
	}))
	defer server.Close()
	client := NewClient(server.URL)
	client.ClientForProxy = func(proxy string) (*http.Client, error) { return http.DefaultClient, nil }
	snapshot, err := client.Fetch(context.Background(), WebToken{AccessToken: "web-token", AccountID: "acct-1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.PlanType != "plus" || !snapshot.Allowed || snapshot.RemainingPercent != 60 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	if snapshot.Credits.Balance != 12.5 || !snapshot.Credits.HasCredits {
		t.Fatalf("credits not parsed: %+v", snapshot.Credits)
	}
	if got, ok := snapshot.EarliestActiveReset(time.Now()); !ok || !got.Equal(reset) {
		t.Fatalf("earliest reset = %s/%v, want %s", got, ok, reset)
	}
}

func TestFetchAcceptsStringCreditsAndDerivesResetAfter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"plus","rate_limit":{"allowed":false,"limit_reached":true,"primary_window":{"used_percent":"100","limit_window_seconds":"18000","reset_after_seconds":"120"}},"credits":{"has_credits":true,"balance":"$4.20"}}`))
	}))
	defer server.Close()
	client := NewClient(server.URL)
	client.ClientForProxy = func(proxy string) (*http.Client, error) { return http.DefaultClient, nil }
	before := time.Now()
	snapshot, err := client.Fetch(context.Background(), WebToken{AccessToken: "web-token"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Credits.Balance != 4.20 {
		t.Fatalf("currency balance was not parsed: %+v", snapshot.Credits)
	}
	if snapshot.PrimaryWindow == nil || snapshot.PrimaryWindow.ResetAt.Before(before.Add(119*time.Second)) || snapshot.PrimaryWindow.ResetAt.After(time.Now().Add(121*time.Second)) {
		t.Fatalf("reset_after fallback missing/incorrect: %+v", snapshot.PrimaryWindow)
	}
	if reset, ok := snapshot.EarliestActiveReset(time.Now()); !ok || time.Until(reset) > 121*time.Second {
		t.Fatalf("derived reset is not active: %s/%v", reset, ok)
	}
}

func TestRemainingPercentRules(t *testing.T) {
	limited := Snapshot{Allowed: false, LimitReached: false, PrimaryWindow: &RateWindow{UsedPercent: 5}}
	if got := limited.ComputeRemainingPercent(); got != 0 {
		t.Fatalf("disallowed should be zero, got %v", got)
	}
	over := Snapshot{Allowed: true, PrimaryWindow: &RateWindow{UsedPercent: 130}}
	if got := over.ComputeRemainingPercent(); got != 0 {
		t.Fatalf("overuse should clamp to zero, got %v", got)
	}
	healthy := Snapshot{Allowed: true, PrimaryWindow: &RateWindow{UsedPercent: 30}, SecondaryWindow: &RateWindow{UsedPercent: 45}}
	if got := healthy.ComputeRemainingPercent(); got != 55 {
		t.Fatalf("remaining = %v, want 55", got)
	}
}

func TestRateWindowAcceptsNumericStringResetAt(t *testing.T) {
	reset := time.Now().Add(time.Hour).Unix()
	var window RateWindow
	if err := json.Unmarshal([]byte(`{"used_percent":10,"reset_at":"`+strconv.FormatInt(reset, 10)+`"}`), &window); err != nil {
		t.Fatal(err)
	}
	if window.ResetAt.Unix() != reset {
		t.Fatalf("numeric string reset_at = %d, want %d", window.ResetAt.Unix(), reset)
	}
}

func TestParseWebTokenInputBearerCurlAndExpiry(t *testing.T) {
	// JWT payload: {"exp":1900000000,"https://api.openai.com/auth":{"chatgpt_account_id":"acct-jwt"}}
	payloadB64 := "eyJleHAiOjE5MDAwMDAwMDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LWp3dCJ9fQ"
	jwt := "eyJhbGciOiJSUzI1NiJ9." + payloadB64 + ".sig_part"

	parsed, err := ParseWebTokenInput("Bearer " + jwt)
	if err != nil {
		t.Fatalf("bearer parse failed: %v", err)
	}
	if parsed.AccessToken != jwt || parsed.AccountID != "acct-jwt" {
		t.Fatalf("unexpected bearer parse: %+v", parsed)
	}
	if exp := TokenExpiry(parsed.AccessToken); exp.Unix() != 1900000000 {
		t.Fatalf("TokenExpiry = %d, want 1900000000", exp.Unix())
	}

	curlSnippet := "curl 'https://chatgpt.com/backend-api/wham/usage' \\\n" +
		"  -H 'authorization: Bearer " + jwt + "' \\\n" +
		"  -H 'chatgpt-account-id: acct-from-header' \\\n" +
		"  -H 'referer: https://chatgpt.com/settings/usage?tab=overview'"
	fromCurl, err := ParseWebTokenInput(curlSnippet)
	if err != nil {
		t.Fatalf("curl parse failed: %v", err)
	}
	if fromCurl.AccessToken != jwt || fromCurl.AccountID != "acct-from-header" {
		t.Fatalf("unexpected curl parse: %+v", fromCurl)
	}
}

func TestBlockingResetNeverBorrowsHealthyWindow(test *testing.T) {
	now := time.Now()
	for _, reset := range []time.Time{{}, now.Add(-time.Minute)} {
		snapshot := Snapshot{
			LimitReached:    true,
			PrimaryWindow:   &RateWindow{UsedPercent: 100, ResetAt: reset},
			SecondaryWindow: &RateWindow{UsedPercent: 20, ResetAt: now.Add(96 * time.Hour)},
		}
		if got, ok := snapshot.BlockingReset(now); ok {
			test.Errorf("full window reset=%v borrowed healthy reset %v", reset, got)
		}
	}
}

func TestBlockingResetUsesExhaustedWindowOverShorterHealthyWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reset10m := now.Add(10 * time.Minute)
	reset2h := now.Add(2 * time.Hour)
	reset96h := now.Add(96 * time.Hour)

	// 5h window still has 80% left (resets in 2h), while 7d window is at 100%
	// (resets in 96h). The blocking reset must be 96h, not 2h.
	weeklyFull := Snapshot{
		Allowed:         false,
		LimitReached:    true,
		PrimaryWindow:   &RateWindow{UsedPercent: 20, LimitWindowSeconds: 18000, ResetAt: reset2h},
		SecondaryWindow: &RateWindow{UsedPercent: 100, LimitWindowSeconds: 604800, ResetAt: reset96h},
	}
	if !weeklyFull.IsExhausted() {
		t.Fatal("weekly-full snapshot must report exhausted")
	}
	if got, ok := weeklyFull.BlockingReset(now); !ok || !got.Equal(reset96h) {
		t.Fatalf("BlockingReset = %v/%v, want 7d reset %v", got, ok, reset96h)
	}

	// 5h window is exhausted (2h), while an unrelated additional rate limit has
	// an unexhausted window resetting in 10m. Blocking reset must stay at 2h.
	withAdditional := Snapshot{
		Allowed:       false,
		LimitReached:  true,
		PrimaryWindow: &RateWindow{UsedPercent: 100, LimitWindowSeconds: 18000, ResetAt: reset2h},
		AdditionalRateLimits: []AdditionalRateLimit{{
			Name:          "spark",
			Allowed:       true,
			LimitReached:  false,
			PrimaryWindow: &RateWindow{UsedPercent: 10, ResetAt: reset10m},
		}},
	}
	if got, ok := withAdditional.BlockingReset(now); !ok || !got.Equal(reset2h) {
		t.Fatalf("BlockingReset with healthy additional limit = %v/%v, want %v", got, ok, reset2h)
	}

	// Both 5h and 7d windows exhausted: must wait for the later reset (96h).
	bothFull := Snapshot{
		Allowed:         false,
		LimitReached:    true,
		PrimaryWindow:   &RateWindow{UsedPercent: 100, ResetAt: reset2h},
		SecondaryWindow: &RateWindow{UsedPercent: 100, ResetAt: reset96h},
	}
	if got, ok := bothFull.BlockingReset(now); !ok || !got.Equal(reset96h) {
		t.Fatalf("BlockingReset when both full = %v/%v, want latest %v", got, ok, reset96h)
	}

	// Even when Allowed is still true, UsedPercent >= 100 counts as exhausted.
	fullByPercent := Snapshot{
		Allowed:         true,
		LimitReached:    false,
		SecondaryWindow: &RateWindow{UsedPercent: 100, ResetAt: reset96h},
	}
	if !fullByPercent.IsExhausted() {
		t.Fatal("100% secondary window must report exhausted")
	}
	if got, ok := fullByPercent.BlockingReset(now); !ok || !got.Equal(reset96h) {
		t.Fatalf("BlockingReset by percent = %v/%v, want %v", got, ok, reset96h)
	}
}
