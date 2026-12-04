package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pi-codex/internal/oauth"
	"pi-codex/internal/upstream"
)

func TestUnauthenticatedCSRFGuardRejectsSameSiteAndDifferentPort(t *testing.T) {
	h := newAdminHarness(t)
	h.handler.AdminPassword = ""
	newRequest := func(origin, fetchSite string) (*httptest.ResponseRecorder, *http.Request) {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/admin/api/accounts/missing/enable", strings.NewReader("{}"))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		return httptest.NewRecorder(), req
	}
	for name, tc := range map[string]struct {
		origin string
		fetch  string
		want   int
	}{
		"different port origin": {origin: "http://127.0.0.1:9999", want: http.StatusForbidden},
		"same-site fetch":       {fetch: "same-site", want: http.StatusForbidden},
		"none fetch":            {fetch: "none", want: http.StatusForbidden},
		"exact origin":          {origin: "http://127.0.0.1:8080", fetch: "same-origin", want: http.StatusNotFound},
		"non browser absent":    {want: http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			recorder, req := newRequest(tc.origin, tc.fetch)
			h.handler.ServeHTTP(recorder, req)
			if recorder.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, tc.want, recorder.Body.String())
			}
		})
	}
}

func TestAdminAccountTestUsesSanitizedDiagnostic(t *testing.T) {
	h := newAdminHarness(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"secret-upstream-body-token"}}`))
	}))
	defer server.Close()
	h.handler.Gateway.Upstream = upstream.NewClient(server.URL)
	id, err := h.pool.UpsertOAuth(oauth.Completion{ClientID: "oaiapp", Token: oauth.TokenSet{
		AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now(), Email: "diag@example.com", Subject: "sub-diag",
	}})
	if err != nil {
		t.Fatal(err)
	}
	response := adminRequest(h.handler, http.MethodPost, "/admin/api/accounts/"+id+"/test", "{}", true)
	if response.Code == http.StatusOK {
		t.Fatal("test endpoint unexpectedly succeeded")
	}
	if strings.Contains(response.Body.String(), "secret-upstream-body-token") {
		t.Fatalf("admin diagnostic leaked raw upstream body: %s", response.Body.String())
	}
}

func TestEditorCanSubmitEmptyWebAccountID(t *testing.T) {
	html := string(indexHTML)
	if !strings.Contains(html, "accountId!==state.editOriginalWebAccountId") {
		t.Fatal("editor does not submit changed empty webAccountId values")
	}
	if strings.Contains(html, "if(accountId&&accountId!==state.editOriginalWebAccountId)") {
		t.Fatal("editor still suppresses empty webAccountId values")
	}
}
