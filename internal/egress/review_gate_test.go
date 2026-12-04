package egress_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"pi-codex/internal/oauth"
	"pi-codex/internal/quota"
	"pi-codex/internal/upstream"
)

func TestCredentialBearingClientsRejectRedirects(t *testing.T) {
	var finalHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			finalHits.Add(1)
			w.WriteHeader(200)
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer server.Close()
	ctx := context.Background()
	_, err := oauth.NewHTTPTokenClient(server.URL+"/redirect").Refresh(ctx, oauth.RefreshRequest{ClientID: "c", RefreshToken: "r", Resource: "res"})
	if err == nil {
		t.Fatal("OAuth client followed redirect")
	}
	_, err = upstream.NewClient(server.URL).Models(ctx, upstream.Request{AccessToken: "token"})
	if err == nil {
		t.Fatal("upstream client followed redirect")
	}
	_, err = quota.NewClient(server.URL+"/redirect").Fetch(ctx, quota.WebToken{AccessToken: "token"}, "")
	if err == nil {
		t.Fatal("quota client followed redirect")
	}
	if finalHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times", finalHits.Load())
	}
}
