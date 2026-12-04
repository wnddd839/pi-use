package oauth

import (
	"context"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

type gateTokenClient struct{}

func (gateTokenClient) Exchange(context.Context, ExchangeRequest) (TokenSet, error) {
	return TokenSet{AccessToken: "a", RefreshToken: "r", ExpiresAt: time.Now().Add(time.Hour)}, nil
}
func (gateTokenClient) Refresh(context.Context, RefreshRequest) (TokenSet, error) {
	return TokenSet{}, nil
}

func newGateManager(t *testing.T) (*Manager, *Session) {
	t.Helper()
	m := NewManager(ManagerConfig{AuthorizeURL: "https://auth.example/authorize", Resource: "resource", RedirectURI: "http://127.0.0.1:1455/auth/callback", HostID: "host", Tokens: gateTokenClient{}})
	session, authorize, err := m.Start("label", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if session == nil || authorize == "" {
		t.Fatal("Start did not return copied session and authorize URL")
	}
	if session == m.sessions[session.ID] {
		t.Fatal("Start returned mutable internal session pointer")
	}
	return m, session
}

func TestCallbackRejectsWrongStateWithoutConsumingPendingSession(t *testing.T) {
	m, session := newGateManager(t)
	base := "http://127.0.0.1:1455/auth/callback"
	if _, err := m.CompleteCallbackURL(context.Background(), session.ID, base+"?error=access_denied&state=wrong"); err == nil {
		t.Fatal("wrong state was accepted")
	}
	status, ok := m.Status(session.ID)
	if !ok || status.Status != SessionStatusPending {
		t.Fatalf("wrong state consumed/failed session: %+v", status)
	}
	if _, err := m.CompleteCallbackURL(context.Background(), "", base+"?error=access_denied"); err == nil {
		t.Fatal("missing state was accepted")
	}
	status, _ = m.Status(session.ID)
	if status.Status != SessionStatusPending {
		t.Fatal("missing state consumed session")
	}
	if _, err := m.CompleteCallbackURL(context.Background(), session.ID, base+"?error=access_denied&state="+url.QueryEscape(session.State)); err == nil {
		t.Fatal("correct error callback should return error")
	}
	status, _ = m.Status(session.ID)
	if status.Status != SessionStatusFailed {
		t.Fatalf("correct error callback did not fail session: %+v", status)
	}
	m.mu.Lock()
	internal := m.sessions[session.ID]
	m.mu.Unlock()
	if internal.State != "" || internal.Verifier != "" || internal.Nonce != "" {
		t.Fatal("terminal session secrets were not retired")
	}
}

func TestCallbackRejectsWrongOriginPathAndListenerHost(t *testing.T) {
	m, session := newGateManager(t)
	goodState := url.QueryEscape(session.State)
	for _, callback := range []string{
		"http://evil.example/auth/callback?error=access_denied&state=" + goodState,
		"http://127.0.0.1:1455/wrong?error=access_denied&state=" + goodState,
	} {
		if _, err := m.CompleteCallbackURL(context.Background(), session.ID, callback); err == nil {
			t.Fatalf("accepted wrong callback %s", callback)
		}
		status, _ := m.Status(session.ID)
		if status.Status != SessionStatusPending {
			t.Fatalf("wrong origin/path consumed session: %+v", status)
		}
	}
	req := httptest.NewRequest("GET", "http://127.0.0.1:1455/auth/callback?error=access_denied&state="+goodState, nil)
	req.Host = "evil.example"
	recorder := httptest.NewRecorder()
	m.CallbackHandler().ServeHTTP(recorder, req)
	if recorder.Code != 400 {
		t.Fatalf("wrong listener Host status=%d", recorder.Code)
	}
	status, _ := m.Status(session.ID)
	if status.Status != SessionStatusPending {
		t.Fatal("wrong listener host consumed session")
	}
}
