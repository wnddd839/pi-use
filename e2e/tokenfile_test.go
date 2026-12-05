package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

func TestLoginStateFileMigration(t *testing.T) {
	fake := newFakeUpstream(t)
	source, target := startGateway(t, fake), startGateway(t, fake)
	const path = "/admin/api/accounts/tokens"
	const password = "test-admin-migration-password"

	source.call(t, "GET", path, "", nil, 403)
	target.call(t, "POST", path, "", map[string]any{}, 403)
	target.call(t, "POST", "/admin/api/accounts/import", "", map[string]any{
		"format": "pi-codex-tokens", "version": 1, "accounts": []any{},
	}, 403)
	original := account("portable", "tok-portable")
	original["proxy"] = "http://proxy-user:proxy-password@127.0.0.1:1"
	original["idToken"] = "example-id-token"
	original["webSessionToken"] = "example-web-token"
	original["webAccountId"] = "example-web-account"
	source.importAccounts(t, original)
	for _, g := range []*gateway{source, target} {
		g.call(t, "POST", "/admin/api/admin-password", "", map[string]any{"password": password}, 200)
	}
	source.call(t, "GET", path, source.key, nil, 401)
	target.call(t, "POST", path, "", map[string]any{}, 401)

	export, headers := source.call(t, "GET", path, password, nil, 200)
	if !strings.Contains(headers.Get("Content-Disposition"), `filename="pi-codex-tokens-v1.json"`) ||
		headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("wrong download headers: %v", headers)
	}
	var file struct {
		Format   string
		Version  int
		Accounts []map[string]any
	}
	if err := json.Unmarshal(export, &file); err != nil || file.Format != "pi-codex-tokens" || file.Version != 1 || len(file.Accounts) != 1 {
		t.Fatalf("invalid login-state export: %v", err)
	}
	record := file.Accounts[0]
	for _, key := range []string{"clientId", "accessToken", "refreshToken", "idToken", "tokenExpiresAt", "webSessionToken", "webAccountId"} {
		if record[key] != original[key] {
			t.Errorf("export did not preserve %s", key)
		}
	}
	for _, field := range []string{`"proxy"`, `"hostId"`, `"stats"`, `"enabled"`, "proxy-password", source.key, password} {
		if bytes.Contains(export, []byte(field)) {
			t.Fatal("non-portable data included in login-state export")
		}
	}

	target.call(t, "POST", path, password, map[string]any{"format": file.Format, "version": 99, "accounts": file.Accounts}, 400)

	backend, err := url.Parse(target.base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(backend) }}
	front := httptest.NewTLSServer(proxy)
	defer front.Close()
	importThroughProxy := func(endpoint, origin, fetchSite, auth string, body []byte, status int) []byte {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, front.URL+endpoint, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status {
			t.Fatalf("import through proxy: HTTP %d, want %d (%v)", res.StatusCode, status, err)
		}
		return data
	}
	bearer := "Bearer " + password
	for _, endpoint := range []string{path, "/admin/api/accounts/import"} {
		importThroughProxy(endpoint, "https://unrelated.example", "cross-site", bearer, export, 403)
		importThroughProxy(endpoint, front.URL, "", bearer, export, 403)
		importThroughProxy(endpoint, front.URL, "same-origin", "", export, 403)
	}
	imported := importThroughProxy(path, front.URL, "same-origin", bearer, export, 200)
	if !bytes.Contains(imported, []byte(`"added":1`)) || !bytes.Contains(imported, []byte(`"tokenFile":true`)) ||
		bytes.Contains(imported, []byte("tok-portable")) {
		t.Fatal("wrong file import result")
	}
	input := map[string]any{"model": "gpt-5.1", "input": "hello"}
	target.call(t, "POST", "/v1/responses", target.key, input, 503)

	id, ok := record["id"].(string)
	if !ok || id == "" {
		t.Fatal("missing exported account ID")
	}
	source.call(t, "POST", "/admin/api/accounts/"+id+"/disable", password, nil, 200)
	target.call(t, "POST", "/admin/api/accounts/"+id+"/enable", password, nil, 200)
	mark := fake.mark()
	target.call(t, "POST", "/v1/responses", target.key, input, 200)
	if calls := fake.since(mark); len(calls) != 1 || calls[0].Auth != "Bearer tok-portable" {
		t.Fatal("destination could not use the imported login state")
	}

	record["accessToken"], record["refreshToken"], record["id"] = "tok-old", "refresh-old", "another-id"
	stale, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	repeated := importThroughProxy("/admin/api/accounts/import", front.URL, "same-origin", bearer, stale, 200)
	if !bytes.Contains(repeated, []byte(`"skipped":1`)) || !bytes.Contains(repeated, []byte(`"tokenFile":true`)) {
		t.Fatal("existing account was not skipped by identity")
	}
	mark = fake.mark()
	target.call(t, "POST", "/v1/responses", target.key, input, 200)
	if calls := fake.since(mark); len(calls) != 1 || calls[0].Auth != "Bearer tok-portable" {
		t.Fatal("existing destination credentials were overridden")
	}
}

func TestAccountExportsPreserveExplicitScope(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	const id = " west, dev "
	one := account("selected", "tok-selected")
	one["id"] = id
	g.importAccounts(t, one, account("other", "tok-other"))
	const password = "test-admin-export-password"
	g.call(t, "POST", "/admin/api/admin-password", "", map[string]any{"password": password}, 200)

	for _, path := range []string{"/admin/api/accounts/tokens?", "/admin/api/accounts/export?full=true&"} {
		for _, query := range []string{"id=", "id=+", "id=%ZZ"} {
			g.call(t, "GET", path+query, password, nil, http.StatusBadRequest)
		}
		g.call(t, "GET", path+"id=missing", password, nil, http.StatusNotFound)

		selector := "id=" + url.QueryEscape(id)
		body, headers := g.call(t, "GET", path+selector+"&"+selector, password, nil, http.StatusOK)
		var exported struct{ Accounts []struct{ ID string } }
		if err := json.Unmarshal(body, &exported); err != nil || len(exported.Accounts) != 1 || exported.Accounts[0].ID != id {
			t.Fatalf("scoped export did not preserve the exact ID: %v", err)
		}
		if !strings.Contains(headers.Get("Content-Disposition"), "west-dev") {
			t.Fatal("repeated selection did not produce a single-account attachment")
		}
		body, _ = g.call(t, "GET", path, password, nil, http.StatusOK)
		if err := json.Unmarshal(body, &exported); err != nil || len(exported.Accounts) != 2 {
			t.Fatalf("unfiltered export did not contain both accounts: %v", err)
		}
	}
}
