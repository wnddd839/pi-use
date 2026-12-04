package proxies

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pi-codex/internal/egress"
)

func TestParsePayloadFormats(t *testing.T) {
	tests := []struct {
		name, input string
		want        int
		scheme      string
	}{
		{"lines", "http://u:p@1.1.1.1:8080#US%20one\nsocks5://2.2.2.2:1080\n3.3.3.3:8080:user:pass:word\n", 3, ""},
		{"json array", `["http://1.1.1.1:8080","socks5h://u:p@2.2.2.2:1080"]`, 2, ""},
		{"json objects", `[{"server":"1.1.1.1","port":1080,"type":"socks5","username":"u","password":"p","name":"node"},{"server":"2.2.2.2","port":443,"type":"http","tls":true}]`, 2, ""},
		{"clash flow", "proxies:\n  - {name: US-1, type: socks5, server: 1.2.3.4, port: 1080, username: u, password: p}\n", 1, "socks5h"},
		{"clash block", "proxies:\n  - name: HK\n    type: http\n    server: example.com\n    port: 8080\n    username: u\n    password: p\n", 1, "http"},
		{"base64", base64.StdEncoding.EncodeToString([]byte("http://1.1.1.1:8080\n")), 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePayload(tc.input, ParseOptions{DefaultScheme: "http"})
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Proxies) != tc.want {
				t.Fatalf("got %d proxies: %#v skipped=%d", len(got.Proxies), got, got.Skipped)
			}
			if tc.scheme != "" && !strings.HasPrefix(got.Proxies[0].URL, tc.scheme+"://") {
				t.Fatalf("scheme %q", got.Proxies[0].URL)
			}
		})
	}
}

func TestParseUnsupportedAndDeduplicate(t *testing.T) {
	got, err := ParsePayload("vmess://abc\nhttp://1.1.1.1:80\nhttp://1.1.1.1:80#Label\nss://abc\n", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Proxies) != 1 || got.Proxies[0].Label != "Label" {
		t.Fatalf("unexpected %#v", got.Proxies)
	}
	if got.UnsupportedSchemes["vmess"] != 1 || got.UnsupportedSchemes["ss"] != 1 || got.Skipped != 2 {
		t.Fatalf("unexpected result %#v", got)
	}
}

func TestMaskAndRedact(t *testing.T) {
	masked := MaskSubscriptionURL("https://user:pass@example.com/sub?token=secret&flag=1")
	if strings.Contains(masked, "pass") || strings.Contains(masked, "secret") || !strings.Contains(masked, "token=***") {
		t.Fatalf("bad mask %q", masked)
	}
	msg := RedactSecrets("fetch https://x:y@example.com/a?token=secret failed secret", "https://x:y@example.com/a?token=secret")
	if strings.Contains(msg, "secret") {
		t.Fatalf("secret leaked: %q", msg)
	}
}

func TestStoreLifecycleAndProbeRecord(t *testing.T) {
	file := Open(t.TempDir() + "/proxies.json")
	entry, _, err := file.Add("socks5://u:p@127.0.0.1:1080", "local", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if entry.ID == "" || entry.URL == "" {
		t.Fatalf("bad entry %#v", entry)
	}
	ok := true
	updated, found, err := file.RecordProbe(entry.ID, egress.ProbeResult{OK: true, IP: "203.0.113.1", ElapsedMS: 7}, time.Now())
	if err != nil || !found || !ok || updated.LastExitIP == "" || updated.LastProbeOK == nil || !*updated.LastProbeOK {
		t.Fatalf("bad probe record %#v found=%v err=%v", updated, found, err)
	}
	removed, _, err := file.Remove(entry.ID)
	if err != nil || !removed {
		t.Fatalf("remove %v %v", removed, err)
	}
}

func TestFetchSubscriptionRedirectLimitAndRedaction(t *testing.T) {
	secret := "token-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sub" {
			_, _ = w.Write([]byte("http://1.1.1.1:8080\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	got, err := FetchSubscription(context.Background(), server.URL+"/sub?token="+secret, "", ParseOptions{})
	if err != nil || len(got.Proxies) != 1 {
		t.Fatalf("got %#v err %v", got, err)
	}
	_, err = FetchSubscription(context.Background(), server.URL+"/missing?token="+secret, "", ParseOptions{})
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Fatalf("secret leaked: %v", err)
	}
}

func TestFetchSubscriptionSizeCap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, MaxSubscriptionBytes+1)) }))
	defer server.Close()
	_, err := FetchSubscription(context.Background(), server.URL, "", ParseOptions{})
	if err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("expected cap error, got %v", err)
	}
}

func TestParsePreservesCredentialCase(t *testing.T) {
	got, err := ParsePayload("HTTP://MiXeDUser:CaseSensitivePass@Example.COM:8080\n", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Proxies) != 1 || !strings.Contains(got.Proxies[0].URL, "MiXeDUser:CaseSensitivePass") {
		t.Fatalf("credential case not preserved: %#v", got.Proxies)
	}
}

func TestParseBase64WithWhitespace(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("http://1.1.1.1:8080\n"))
	wrapped := encoded[:8] + "\n" + encoded[8:]
	got, err := ParsePayload(wrapped, ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Proxies) != 1 {
		t.Fatalf("wrapped base64 not parsed: %#v", got)
	}
}
