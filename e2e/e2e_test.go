// Package e2e black-box-tests the real pi-codex binary against a fake
// upstream that records every request. Each test boots an isolated gateway
// process with its own state/env files and random ports.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var binaryPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pi-codex-e2e-build")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binaryPath = filepath.Join(dir, "pi-codex.exe")
	build := exec.Command("go", "build", "-o", binaryPath, "./cmd/pi-codex")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build failed: %v\n%s", err, out))
	}
	m.Run()
}

// ---------- fake upstream ----------

const fakeWebLoginCookie = "eyJhbGciOiJkaXIifQ..aXY.CGNpcGhlcg.dGFn"

type recordedRequest struct {
	Method  string
	Path    string
	Auth    string
	Headers map[string]string
	Body    map[string]any
	Raw     string
}

type fakeUpstream struct {
	t                  *testing.T
	server             *httptest.Server
	mu                 sync.Mutex
	requests           []recordedRequest
	failModels         bool
	modelsBody         string
	lastSessionCookie  string
	expireRenewedToken bool
	webHits            atomic.Int32
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{t: t}
	f.modelsBody = `{"models":[{"slug":"gpt-6.2-sol","display_name":"GPT 6.2 Sol","visibility":"list","description":"Fast coding model","context_window":500000,"max_context_window":872000,"default_reasoning_level":"low","supported_reasoning_levels":[{"effort":"low","description":"Fast"},{"effort":"high","description":"Deep"},{"effort":"xhigh","description":"Deeper"}],"input_modalities":["text","image"],"supports_parallel_tool_calls":true,"model_messages":{"instructions_template":"huge"}},{"slug":"gpt-internal","display_name":"Internal","visibility":"hidden"},{"slug":"gpt-5.5","display_name":"GPT 5.5","visibility":"list"}]}`
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		f.record(r, nil, "")
		if f.failModels {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error":{"message":"boom"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, f.modelsBody)
	})
	mux.HandleFunc("/v1/responses", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.record(r, body, string(raw))
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(auth, "tok-quota"):
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"usage limit"}}`)
			return
		case strings.Contains(auth, "tok-ineligible"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"code":"subscription_sharing_user_not_eligible","message":"not eligible"}}`)
			return
		case strings.Contains(auth, "tok-deactivated"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"code":"account_deactivated","message":"private details"}}`)
			return
		case strings.Contains(auth, "tok-edge"):
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>`)
			return
		case strings.Contains(auth, "tok-short-429"):
			w.Header().Set("Retry-After-Ms", "150")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"code":"rate_limit_exceeded","message":"brief limit"}}`)
			return
		}
		serveResponsesStream(w, body)
	})
	mux.HandleFunc("/backend-api/wham/usage", func(w http.ResponseWriter, r *http.Request) {
		f.webHits.Add(1)
		auth := r.Header.Get("Authorization")
		if strings.Contains(auth, "web-cf") {
			w.Header().Set("Cf-Mitigated", "challenge")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<html><title>Just a moment...</title></html>`)
			return
		}
		f.mu.Lock()
		expired := f.expireRenewedToken && strings.Contains(auth, "web-renewed2")
		f.mu.Unlock()
		if expired || strings.Contains(auth, "web-expired") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"detail":"expired"}`)
			return
		}
		time.Sleep(time.Second)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"plan_type":"plus","email":"web@example.com","account_id":"acct-web","rate_limit":{"allowed":true,"limit_reached":false},"credits":{"has_credits":false}}`)
	})
	mux.HandleFunc("/api/auth/session", func(w http.ResponseWriter, r *http.Request) {
		f.webHits.Add(1)
		cookie := ""
		if c, err := r.Cookie("__Secure-next-auth.session-token"); err == nil {
			cookie = c.Value
		}
		f.mu.Lock()
		f.lastSessionCookie = cookie
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch cookie {
		case "st-good":
			_, _ = fmt.Fprintf(w, `{"accessToken":%q,"sessionToken":"st-rotated","user":{"email":"web@example.com"}}`, webJWT("web-renewed"))
		case fakeWebLoginCookie:
			w.Header().Add("Set-Cookie", "__Secure-next-auth.session-token.0=st-ch; Path=/")
			w.Header().Add("Set-Cookie", "__Secure-next-auth.session-token.1=unk; Path=/")
			_, _ = fmt.Fprintf(w, `{"accessToken":%q}`, webJWT("web-renewed2"))
		case "st-chunk":
			_, _ = fmt.Fprintf(w, `{"accessToken":%q,"sessionToken":"st-next"}`, webJWT("web-renewed3"))
		default:
			_, _ = fmt.Fprint(w, `{}`)
		}
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeUpstream) record(r *http.Request, body map[string]any, raw string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, recordedRequest{
		Method: r.Method,
		Path:   r.URL.Path,
		Auth:   r.Header.Get("Authorization"),
		Headers: map[string]string{
			"User-Agent":          r.Header.Get("User-Agent"),
			"session-id":          r.Header.Get("session-id"),
			"x-client-request-id": r.Header.Get("x-client-request-id"),
			"OpenAI-Organization": r.Header.Get("OpenAI-Organization"),
			"OpenAI-Project":      r.Header.Get("OpenAI-Project"),
		},
		Body: body,
		Raw:  raw,
	})
}

func (f *fakeUpstream) responsesRequests() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedRequest
	for _, r := range f.requests {
		if r.Path == "/v1/responses" {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeUpstream) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeUpstream) since(mark int) []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests[mark:]...)
}

func serveResponsesStream(w http.ResponseWriter, body map[string]any) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	send := func(event string, data any) {
		b, _ := json.Marshal(data)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		if fl != nil {
			fl.Flush()
		}
	}
	mkresp := func(status string, output []any, usage any) map[string]any {
		return map[string]any{"id": "resp_fake", "object": "response", "status": status, "model": "gpt-5.1", "output": output, "usage": usage, "reasoning": body["reasoning"]}
	}
	send("response.created", map[string]any{"type": "response.created", "response": mkresp("in_progress", nil, nil)})
	if inputWantsTool(body) {
		item := map[string]any{"id": "fc_1", "type": "function_call", "call_id": "call_abc", "name": "get_weather", "arguments": "", "status": "in_progress"}
		send("response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": item})
		send("response.function_call_arguments.delta", map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc_1", "output_index": 0, "delta": `{"location":"Paris"}`})
		send("response.function_call_arguments.done", map[string]any{"type": "response.function_call_arguments.done", "item_id": "fc_1", "output_index": 0, "arguments": `{"location":"Paris"}`})
		doneItem := map[string]any{"id": "fc_1", "type": "function_call", "call_id": "call_abc", "name": "get_weather", "arguments": `{"location":"Paris"}`, "status": "completed"}
		send("response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": doneItem})
		usage := map[string]any{"input_tokens": 20, "output_tokens": 10, "total_tokens": 30}
		send("response.completed", map[string]any{"type": "response.completed", "response": mkresp("completed", []any{doneItem}, usage)})
		return
	}
	if body["model"] == "stats-first-text" {
		send("response.reasoning_summary_text.delta", map[string]any{"type": "response.reasoning_summary_text.delta", "delta": "Thinking"})
		time.Sleep(100 * time.Millisecond)
	}
	item := map[string]any{"id": "msg_1", "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}}
	send("response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": item})
	send("response.content_part.added", map[string]any{"type": "response.content_part.added", "item_id": "msg_1", "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": ""}})
	full := "Hello from fake upstream!"
	for _, d := range []string{"Hello", " from", " fake", " upstream!"} {
		send("response.output_text.delta", map[string]any{"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "content_index": 0, "delta": d})
	}
	send("response.output_text.done", map[string]any{"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0, "content_index": 0, "text": full})
	doneItem := map[string]any{"id": "msg_1", "type": "message", "status": "completed", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": full}}}
	send("response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": doneItem})
	usage := map[string]any{"input_tokens": 12, "output_tokens": 9, "total_tokens": 21,
		"input_tokens_details": map[string]any{"cached_tokens": 4}, "output_tokens_details": map[string]any{"reasoning_tokens": 3}}
	send("response.completed", map[string]any{"type": "response.completed", "response": mkresp("completed", []any{doneItem}, usage)})
}

func inputWantsTool(body map[string]any) bool {
	raw, _ := json.Marshal(body["input"])
	return strings.Contains(string(raw), "TOOL")
}

// ---------- gateway process harness ----------

type gateway struct {
	t    *testing.T
	fake *fakeUpstream
	base string
	cmd  *exec.Cmd
	key  string
	dir  string
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func startGateway(t *testing.T, fake *fakeUpstream) *gateway {
	t.Helper()
	return startGatewayIn(t, fake, t.TempDir())
}

func startGatewayIn(t *testing.T, fake *fakeUpstream, dir string) *gateway {
	t.Helper()
	listenPort := freePort(t)
	callbackPort := freePort(t)
	g := &gateway{
		t:    t,
		fake: fake,
		base: fmt.Sprintf("http://127.0.0.1:%d", listenPort),
		key:  "test-key",
		dir:  dir,
	}
	g.cmd = exec.Command(binaryPath)
	g.cmd.Dir = dir
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(variable), "PI_CODEX_") {
			g.cmd.Env = append(g.cmd.Env, variable)
		}
	}
	g.cmd.Env = append(g.cmd.Env,
		"HOME="+dir,
		"USERPROFILE="+dir,
		"PI_CODEX_ENV_FILE="+filepath.Join(dir, "pi.env"),
		"PI_CODEX_STATE_FILE="+filepath.Join(dir, "state", "state.json"),
		fmt.Sprintf("PI_CODEX_LISTEN_ADDR=127.0.0.1:%d", listenPort),
		fmt.Sprintf("PI_CODEX_OAUTH_CALLBACK_ADDR=127.0.0.1:%d", callbackPort),
		"PI_CODEX_UPSTREAM_BASE_URL="+fake.server.URL+"/v1",
		"PI_CODEX_CHATGPT_USAGE_URL="+fake.server.URL+"/backend-api/wham/usage",
		"PI_CODEX_CHATGPT_SESSION_URL="+fake.server.URL+"/api/auth/session",
		"PI_CODEX_API_KEYS=test-key",
		"PI_CODEX_MODELS_CACHE_TTL=1s",
	)
	if testing.Verbose() {
		g.cmd.Stdout = os.Stderr
		g.cmd.Stderr = os.Stderr
	}
	if err := g.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = g.cmd.Process.Kill()
		_ = g.cmd.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(g.base + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return g
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("gateway did not become healthy")
	return nil
}

func (g *gateway) importAccounts(t *testing.T, accounts ...map[string]any) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"accounts": accounts})
	req, _ := http.NewRequest("POST", g.base+"/admin/api/accounts/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("import failed: %d %s", resp.StatusCode, body)
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if int(result["added"].(float64)) != len(accounts) {
		t.Fatalf("import added=%v want %d: %s", result["added"], len(accounts), body)
	}
}

func account(label, token string) map[string]any {
	return map[string]any{
		"label":          label,
		"email":          label + "@example.com",
		"sub":            "sub-" + label,
		"clientId":       "cid",
		"accessToken":    token,
		"refreshToken":   "rt-" + token,
		"tokenExpiresAt": "2099-01-01T00:00:00Z",
		"enabled":        true,
	}
}

func (g *gateway) post(t *testing.T, path string, payload any, headers map[string]string) (int, []byte, http.Header) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", g.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.key)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, resp.Header
}

type sseEvent struct {
	event, data string
}

func (g *gateway) postSSE(t *testing.T, path string, payload any, headers map[string]string) ([]sseEvent, int) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", g.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.key)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var events []sseEvent
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	var cur sseEvent
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if cur.event != "" || cur.data != "" {
				events = append(events, cur)
				cur = sseEvent{}
			}
			continue
		}
		if strings.HasPrefix(line, "event: ") {
			cur.event = strings.TrimPrefix(line, "event: ")
		} else if strings.HasPrefix(line, "data: ") {
			if cur.data != "" {
				cur.data += "\n"
			}
			cur.data += strings.TrimPrefix(line, "data: ")
		}
	}
	if cur.event != "" || cur.data != "" {
		events = append(events, cur)
	}
	return events, resp.StatusCode
}

func (g *gateway) adminAccounts(t *testing.T) []map[string]any {
	t.Helper()
	resp, err := http.Get(g.base + "/admin/api/accounts")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var decoded struct {
		Accounts []map[string]any `json:"accounts"`
	}
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("admin accounts decode: %v: %s", err, body)
	}
	return decoded.Accounts
}

func tokOf(auth string) string {
	for _, tok := range []string{"tok-quota", "tok-ineligible", "tok-edge", "tok-ok", "tok-ok2"} {
		if strings.Contains(auth, tok) {
			return tok
		}
	}
	return auth
}

// ---------- scenarios ----------

func TestResponsesStreamAndNonStream(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))

	events, status := g.postSSE(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "hello", "stream": true}, nil)
	if status != 200 {
		t.Fatalf("stream status=%d", status)
	}
	var types []string
	for _, e := range events {
		types = append(types, e.event)
	}
	if len(types) == 0 || types[0] != "response.created" || types[len(types)-1] != "response.completed" {
		t.Fatalf("SSE sequence wrong: %v", types)
	}
	hasDelta := false
	for _, typ := range types {
		if typ == "response.output_text.delta" {
			hasDelta = true
		}
	}
	if !hasDelta {
		t.Fatalf("no output_text.delta in %v", types)
	}

	status, body, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "hello", "stream": false}, nil)
	if status != 200 {
		t.Fatalf("non-stream status=%d body=%s", status, body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	text := extractOutputText(decoded)
	if text != "Hello from fake upstream!" {
		t.Fatalf("aggregated text=%q", text)
	}
	usage, _ := decoded["usage"].(map[string]any)
	if usage["output_tokens"].(float64) != 9 {
		t.Fatalf("usage wrong: %v", usage)
	}
	for _, request := range fake.responsesRequests() {
		if _, present := request.Body["service_tier"]; present {
			t.Fatal("gateway forced a service tier on an ordinary request")
		}
	}
}

func TestChatCompletions(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	messages := []any{map[string]any{"role": "user", "content": "hello"}}

	status, body, _ := g.post(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": messages, "stream": false}, nil)
	if status != 200 {
		t.Fatalf("chat status=%d body=%s", status, body)
	}
	var chat map[string]any
	if err := json.Unmarshal(body, &chat); err != nil {
		t.Fatal(err)
	}
	if chat["object"] != "chat.completion" {
		t.Fatalf("object=%v", chat["object"])
	}
	content := chat["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"]
	if content != "Hello from fake upstream!" {
		t.Fatalf("content=%v", content)
	}
	if chat["usage"] == nil {
		t.Fatal("non-stream chat missing usage")
	}

	// streaming default: usage chunk expected
	events, status := g.postSSE(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": messages, "stream": true}, nil)
	if status != 200 {
		t.Fatalf("chat stream status=%d", status)
	}
	chunkShape, usageChunk, doneSeen := false, false, false
	for _, e := range events {
		if strings.TrimSpace(e.data) == "[DONE]" {
			doneSeen = true
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(e.data), &m) == nil {
			if m["object"] == "chat.completion.chunk" {
				chunkShape = true
			}
			if m["usage"] != nil {
				usageChunk = true
			}
		}
	}
	if !chunkShape || !usageChunk || !doneSeen {
		t.Fatalf("stream chunks wrong: shape=%v usage=%v done=%v", chunkShape, usageChunk, doneSeen)
	}

	// include_usage:false suppresses the usage chunk
	events, _ = g.postSSE(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": messages, "stream": true, "stream_options": map[string]any{"include_usage": false}}, nil)
	for _, e := range events {
		var m map[string]any
		if json.Unmarshal([]byte(e.data), &m) == nil && m["usage"] != nil {
			t.Fatal("usage chunk emitted despite include_usage:false")
		}
	}

	// tools in both shapes
	tools := []any{map[string]any{"type": "function", "function": map[string]any{"name": "get_weather", "parameters": map[string]any{"type": "object"}}}}
	toolMessages := []any{map[string]any{"role": "user", "content": "TOOL please"}}
	status, body, _ = g.post(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": toolMessages, "tools": tools, "stream": false}, nil)
	if status != 200 {
		t.Fatalf("tools status=%d body=%s", status, body)
	}
	var toolChat map[string]any
	if err := json.Unmarshal(body, &toolChat); err != nil {
		t.Fatalf("tool chat decode: %v: %s", err, body)
	}
	toolCalls := toolChat["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"]
	if toolCalls == nil || len(toolCalls.([]any)) == 0 {
		t.Fatalf("non-stream tool_calls missing: %s", body)
	}
	first := toolCalls.([]any)[0].(map[string]any)
	if first["id"] != "call_abc" || first["function"].(map[string]any)["name"] != "get_weather" {
		t.Fatalf("tool call wrong: %v", first)
	}

	events, _ = g.postSSE(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": toolMessages, "tools": tools, "stream": true}, nil)
	streamHasTool, streamHasIndex := false, false
	for _, e := range events {
		var m map[string]any
		if json.Unmarshal([]byte(e.data), &m) != nil {
			continue
		}
		for _, ch := range m["choices"].([]any) {
			delta, _ := ch.(map[string]any)["delta"].(map[string]any)
			for _, tc := range asArray(delta["tool_calls"]) {
				streamHasTool = true
				if _, has := tc.(map[string]any)["index"]; has {
					streamHasIndex = true
				}
			}
		}
	}
	if !streamHasTool || !streamHasIndex {
		t.Fatalf("stream tool_calls wrong: tool=%v index=%v", streamHasTool, streamHasIndex)
	}
}

func TestFailover429(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("quota", "tok-quota"), account("ok", "tok-ok"))
	mark := fake.mark()
	for i := 0; i < 3; i++ {
		status, body, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": false}, nil)
		if status != 200 {
			t.Fatalf("failover request %d status=%d body=%s", i, status, body)
		}
	}
	var tokens []string
	for _, r := range fake.since(mark) {
		if r.Path == "/v1/responses" {
			tokens = append(tokens, tokOf(r.Auth))
		}
	}
	sawQuota, sawOk := false, false
	for _, tok := range tokens {
		if tok == "tok-quota" {
			sawQuota = true
		}
		if tok == "tok-ok" {
			sawOk = true
		}
	}
	if !sawQuota || !sawOk {
		t.Fatalf("expected both accounts upstream, got %v", tokens)
	}
	// the quota account must show a cooldown in admin
	for _, a := range g.adminAccounts(t) {
		rotation, ok := a["rotation"].(map[string]any)
		if !ok || len(asArray(rotation["days"])) != 7 {
			t.Fatalf("missing daily rotation stats: %v", rotation)
		}
		if a["label"] == "quota" {
			if rotation["rounds"] != float64(1) || rotation["switches"] != float64(1) || rotation["completed"] != float64(0) {
				t.Fatalf("incorrect quota attribution: %v", rotation)
			}
			until, _ := a["upstreamCooldownUntil"].(string)
			if until == "" || strings.HasPrefix(until, "0001-") {
				t.Fatalf("quota account not cooling: %v", a)
			}
		} else if rotation["rounds"] != float64(0) || rotation["completed"] != float64(3) {
			t.Fatalf("incorrect successful account stats: %v", rotation)
		}
	}
}

func TestUpstreamHygiene(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	payload := map[string]any{
		"model": "gpt-5.1", "input": "plain string input", "stream": false, "store": true,
		"temperature": 0.5, "max_output_tokens": 50, "prompt_cache_retention": "24h",
		"top_p": 0.9, "truncation": "auto", "user": "u", "metadata": map[string]any{"k": "v"},
		"background": true, "conversation": "c", "max_tool_calls": 2, "moderation": "m",
		"multi_agent": true, "prompt": "p", "safety_identifier": "s", "top_logprobs": 3,
		"previous_response_id": "resp_x",
	}
	g.post(t, "/v1/responses", payload, map[string]string{"X-Pi-Codex-Session": "sess-1"})
	requests := fake.responsesRequests()
	if len(requests) == 0 {
		t.Fatal("no upstream request recorded")
	}
	upstream := requests[len(requests)-1]
	body := upstream.Body
	if body["stream"] != true || body["store"] != false {
		t.Fatalf("stream/store not forced: %v %v", body["stream"], body["store"])
	}
	for _, field := range []string{"temperature", "max_output_tokens", "prompt_cache_retention", "top_p", "truncation", "user", "metadata", "background", "conversation", "max_tool_calls", "moderation", "multi_agent", "prompt", "safety_identifier", "top_logprobs", "previous_response_id", "prompt_cache_options"} {
		if _, present := body[field]; present {
			t.Fatalf("unsupported field %s not stripped: %s", field, upstream.Raw)
		}
	}
	// string input must become an array of messages
	input, ok := body["input"].([]any)
	if !ok || len(input) != 1 {
		t.Fatalf("string input not converted to array: %s", upstream.Raw)
	}
	item := input[0].(map[string]any)
	if item["role"] != "user" || item["content"] != "plain string input" {
		t.Fatalf("converted input wrong: %v", item)
	}
	// headers
	if upstream.Headers["OpenAI-Organization"] != "" || upstream.Headers["OpenAI-Project"] != "" {
		t.Fatal("org/project headers leaked")
	}
	if !strings.Contains(upstream.Auth, "tok-ok") {
		t.Fatalf("auth missing: %q", upstream.Auth)
	}
	if upstream.Headers["session-id"] == "" || upstream.Headers["x-client-request-id"] == "" {
		t.Fatalf("affinity headers missing: %v", upstream.Headers)
	}
	if strings.Contains(strings.ToLower(upstream.Headers["User-Agent"]), "pi-codex") || strings.Contains(upstream.Headers["User-Agent"], "Go-http-client") {
		t.Fatalf("leaked proxy or Go default User-Agent: %q", upstream.Headers["User-Agent"])
	}
	if strings.HasPrefix(upstream.Headers["session-id"], "prefix:") || upstream.Headers["session-id"] == "sess-1" {
		t.Fatalf("raw or prefix session-id leaked upstream: %q", upstream.Headers["session-id"])
	}

	// system role rewritten to developer for array input
	g.post(t, "/v1/responses", map[string]any{
		"model": "gpt-5.1", "stream": false,
		"input": []any{
			map[string]any{"type": "message", "role": "system", "content": "be terse"},
			map[string]any{"type": "message", "role": "user", "content": "hi"},
		},
	}, nil)
	requests = fake.responsesRequests()
	upstream = requests[len(requests)-1]
	items := upstream.Body["input"].([]any)
	if items[0].(map[string]any)["role"] != "developer" {
		t.Fatalf("system role not rewritten: %s", upstream.Raw)
	}
	if items[1].(map[string]any)["role"] != "user" {
		t.Fatalf("user role mangled: %s", upstream.Raw)
	}
}

func TestUnsupportedToolsStripped(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	status, body, _ := g.post(t, "/v1/responses", map[string]any{
		"model": "gpt-6.2-sol", "stream": false,
		"tools": []any{
			map[string]any{"type": "function", "name": "read", "parameters": map[string]any{"type": "object"}, "defer_loading": true},
			map[string]any{"type": "tool_search"},
			map[string]any{"type": "image_generation"},
			map[string]any{"type": "web_search_preview"},
			map[string]any{"type": "namespace", "name": "mcp", "tools": []any{
				map[string]any{"type": "function", "name": "mcp_call", "defer_loading": true},
				map[string]any{"type": "tool_search"},
			}},
		},
		"tool_choice": map[string]any{"type": "tool_search"},
		"input": []any{
			map[string]any{"type": "additional_tools", "role": "developer", "tools": []any{
				map[string]any{"type": "tool_search"},
				map[string]any{"type": "function", "name": "extra", "defer_loading": true},
			}},
			map[string]any{"type": "tool_search_call", "id": "ts_1", "call_id": "c1"},
			map[string]any{"type": "tool_search_output", "call_id": "c1"},
			map[string]any{"role": "user", "content": "hi"},
		},
	}, nil)
	if status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	requests := fake.responsesRequests()
	raw := requests[len(requests)-1].Raw
	sent := requests[len(requests)-1].Body
	if strings.Contains(raw, "tool_search") || strings.Contains(raw, "image_generation") || strings.Contains(raw, "defer_loading") {
		t.Fatalf("unsupported tool content forwarded: %s", raw)
	}
	tools := asArray(sent["tools"])
	if len(tools) != 3 {
		t.Fatalf("want function+web_search+namespace, got %s", raw)
	}
	if tools[1].(map[string]any)["type"] != "web_search" {
		t.Fatalf("web_search_preview not normalized: %s", raw)
	}
	if nested := asArray(tools[2].(map[string]any)["tools"]); len(nested) != 1 {
		t.Fatalf("namespace tools not filtered: %s", raw)
	}
	if sent["tool_choice"] != "auto" {
		t.Fatalf("tool_choice not reset: %s", raw)
	}
	input := asArray(sent["input"])
	if len(input) != 2 || len(asArray(input[0].(map[string]any)["tools"])) != 1 {
		t.Fatalf("input tool_search items/additional_tools not cleaned: %s", raw)
	}
}

func TestChatReasoningEffortRequestsSummary(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	status, body, _ := g.post(t, "/v1/chat/completions", map[string]any{
		"model": "gpt-6.2-sol", "reasoning_effort": "xhigh",
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	}, nil)
	if status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	requests := fake.responsesRequests()
	reasoning, _ := requests[len(requests)-1].Body["reasoning"].(map[string]any)
	if reasoning["effort"] != "xhigh" || reasoning["summary"] != "auto" {
		t.Fatalf("reasoning=%v", reasoning)
	}
}

func TestUsageJournal(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("quota", "tok-quota"), account("ok", "tok-ok"))
	chat := map[string]any{"model": "gpt-6.2-sol", "reasoning_effort": "high", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}
	for i := 0; i < 2; i++ {
		if status, body, _ := g.post(t, "/v1/chat/completions", chat, nil); status != 200 {
			t.Fatalf("chat status=%d body=%s", status, body)
		}
	}
	events, status := g.postSSE(t, "/v1/responses", map[string]any{
		"model": "stats-first-text", "stream": true, "temperature": 0.3, "reasoning": map[string]any{"effort": "low"},
		"input": "hi", "tools": []any{map[string]any{"type": "tool_search"}, map[string]any{"type": "function", "name": "read"}},
	}, map[string]string{"X-Pi-Codex-Session": "conv-1"})
	if status != 200 || len(events) == 0 {
		t.Fatalf("stream status=%d events=%d", status, len(events))
	}
	_, toolStatus := g.postSSE(t, "/v1/chat/completions", map[string]any{
		"model": "gpt-5.1", "stream": true, "messages": []any{map[string]any{"role": "user", "content": "TOOL"}},
	}, nil)
	if toolStatus != 200 {
		t.Fatalf("tool-only stream status=%d", toolStatus)
	}
	accountID := g.accountIDs(t)["ok"]
	g.call(t, http.MethodPost, "/admin/api/accounts/"+accountID+"/test", "", nil, 200)

	req, _ := http.NewRequest("GET", g.base+"/admin/api/usage?range=today", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var view struct {
		Summary struct {
			Requests        int64 `json:"requests"`
			InputTokens     int64 `json:"inputTokens"`
			CachedTokens    int64 `json:"cachedTokens"`
			ReasoningTokens int64 `json:"reasoningTokens"`
			FirstTokenCount int64 `json:"firstTokenCount"`
			AvgFirstTokenMs int64 `json:"avgFirstTokenMs"`
		} `json:"summary"`
		ByEffort []struct {
			Key string `json:"key"`
		} `json:"byEffort"`
		Requests []map[string]any `json:"requests"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatalf("usage decode: %v: %s", err, raw)
	}
	if view.Summary.Requests != 4 || view.Summary.InputTokens != 56 || view.Summary.CachedTokens != 12 || view.Summary.ReasoningTokens != 9 ||
		view.Summary.FirstTokenCount != 1 || view.Summary.AvgFirstTokenMs < 90 {
		t.Fatalf("summary wrong: %s", raw)
	}
	if len(view.Requests) != 4 || view.Requests[0]["firstTokenMs"] != nil {
		t.Fatalf("want 4 journal entries and no first-text timing for the tool-only stream: %s", raw)
	}
	var overview struct {
		UsageToday json.RawMessage `json:"usageToday"`
	}
	overviewBody, _ := g.call(t, http.MethodGet, "/admin/api/overview", "", nil, 200)
	if err := json.Unmarshal(overviewBody, &overview); err != nil {
		t.Fatal(err)
	}
	var usageView struct{ Summary json.RawMessage }
	if err := json.Unmarshal(raw, &usageView); err != nil || !bytes.Equal(usageView.Summary, overview.UsageToday) {
		t.Fatalf("overview totals should equal today's journal after a connectivity test: %v", err)
	}
	stream := view.Requests[1]
	if stream["endpoint"] != "responses" || stream["stream"] != true || stream["sentEffort"] != "low" || stream["echoEffort"] != "low" ||
		stream["status"] != "ok" || stream["session"] == nil || stream["accountLabel"] != "ok" || stream["firstTokenMs"] == nil {
		t.Fatalf("stream entry wrong: %v", stream)
	}
	if !strings.Contains(fmt.Sprint(stream["strippedFields"]), "temperature") || !strings.Contains(fmt.Sprint(stream["droppedTools"]), "tool_search") || stream["toolCount"] != float64(1) {
		t.Fatalf("sanitize report missing: %v", stream)
	}
	failedOver := false
	for _, entry := range view.Requests[2:] {
		if entry["endpoint"] != "chat.completions" || entry["requestedEffort"] != "high" || entry["sentEffort"] != "high" || entry["sentSummary"] != "auto" || entry["status"] != "ok" || entry["firstTokenMs"] != nil {
			t.Fatalf("chat entry wrong: %v", entry)
		}
		if entry["attempts"] == float64(2) && strings.Contains(fmt.Sprint(entry["failovers"]), "quota") {
			failedOver = true
		}
	}
	if !failedOver {
		t.Fatalf("no entry recorded the quota failover: %s", raw)
	}
	keys := map[string]bool{}
	for _, row := range view.ByEffort {
		keys[row.Key] = true
	}
	if !keys["high"] || !keys["low"] {
		t.Fatalf("byEffort wrong: %+v", view.ByEffort)
	}

	journalPath := filepath.Join(g.dir, "state", "usage.json")
	deadline := time.Now().Add(8 * time.Second)
	for {
		data, err := os.ReadFile(journalPath)
		if err == nil && strings.Contains(string(data), `"sentEffort":"low"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("journal not persisted to %s", journalPath)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func TestAuthEnforcement(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	raw, _ := json.Marshal(map[string]any{"model": "gpt-5.1", "input": "hi"})
	for _, tc := range []struct {
		name string
		key  string
	}{
		{"no key", ""},
		{"wrong key", "wrong"},
	} {
		req, _ := http.NewRequest("POST", g.base+"/v1/responses", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if tc.key != "" {
			req.Header.Set("Authorization", "Bearer "+tc.key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("%s: status=%d want 401", tc.name, resp.StatusCode)
		}
	}
	for _, path := range []string{"/health", "/readyz"} {
		resp, err := http.Get(g.base + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s status=%d body=%s", path, resp.StatusCode, body)
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatalf("%s not json: %s", path, body)
		}
	}
}

func TestModelsConversionAndFallback(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	resp, err := getWithKey(g.base+"/v1/models", g.key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("models not json: %s", body)
	}
	if decoded["object"] != "list" {
		t.Fatalf("object=%v body=%s", decoded["object"], body)
	}
	var ids []string
	names := map[string]string{}
	for _, entry := range decoded["data"].([]any) {
		m := entry.(map[string]any)
		ids = append(ids, m["id"].(string))
		if dn, ok := m["display_name"].(string); ok {
			names[m["id"].(string)] = dn
		}
		if m["object"] != "model" || m["owned_by"] != "openai" {
			t.Fatalf("entry shape wrong: %v", m)
		}
	}
	if len(ids) != 2 || ids[0] != "gpt-6.2-sol" || ids[1] != "gpt-5.5" {
		t.Fatalf("visibility filter/order wrong: %v", ids)
	}
	if names["gpt-6.2-sol"] != "GPT 6.2 Sol" {
		t.Fatalf("display_name missing: %v", names)
	}
	sol := decoded["data"].([]any)[0].(map[string]any)
	if sol["context_window"] != float64(512000) || sol["context_length"] != float64(512000) || sol["max_context_window"] != float64(512000) {
		t.Fatalf("context metadata missing: %v", sol)
	}
	if sol["reasoning"] != true || sol["default_reasoning_level"] != "low" {
		t.Fatalf("reasoning metadata missing: %v", sol)
	}
	efforts := asArray(sol["reasoning_efforts"])
	if len(efforts) != 3 || efforts[0] != "low" || efforts[2] != "xhigh" {
		t.Fatalf("reasoning efforts wrong: %v", sol["reasoning_efforts"])
	}
	if sol["supports_vision"] != true || sol["model_messages"] != nil {
		t.Fatalf("modalities/leak wrong: %v", sol)
	}

	// single-model lookup
	resp, err = getWithKey(g.base+"/v1/models/gpt-6.2-sol", g.key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var single map[string]any
	if err := json.Unmarshal(body, &single); err != nil || resp.StatusCode != 200 || single["id"] != "gpt-6.2-sol" || single["context_window"] != float64(512000) {
		t.Fatalf("single model status=%d body=%s", resp.StatusCode, body)
	}
	resp, err = getWithKey(g.base+"/v1/models/nope", g.key)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown model status=%d", resp.StatusCode)
	}

	// upstream failure -> curated fallback, still 200
	fake.failModels = true
	time.Sleep(1100 * time.Millisecond) // cache TTL is 1s in tests
	resp, err = getWithKey(g.base+"/v1/models?fresh=1", g.key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("fallback status=%d", resp.StatusCode)
	}
	var fallback map[string]any
	if err := json.Unmarshal(body, &fallback); err != nil {
		t.Fatalf("fallback decode: %v: %s", err, body)
	}
	var fallbackIDs []string
	for _, entry := range fallback["data"].([]any) {
		model := entry.(map[string]any)
		if model["context_window"] != 512000.0 {
			t.Fatalf("incorrect fallback window: %v", model)
		}
		fallbackIDs = append(fallbackIDs, model["id"].(string))
	}
	if len(fallbackIDs) == 0 || fallbackIDs[0] != "gpt-6.2-sol" {
		t.Fatalf("fallback list wrong: %v", fallbackIDs)
	}
	want := []string{"gpt-6.2-sol", "gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna", "gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5.3-codex"}
	if len(fallbackIDs) != len(want) {
		t.Fatalf("fallback ids=%v want %v", fallbackIDs, want)
	}
	for i := range want {
		if fallbackIDs[i] != want[i] {
			t.Fatalf("fallback ids=%v want %v", fallbackIDs, want)
		}
	}
	fake.failModels = false
}

func TestModelsFailureDoesNotCooldownAccount(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))
	fake.failModels = true
	resp, err := getWithKey(g.base+"/v1/models", g.key)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	fake.failModels = false
	// the single account must still serve responses traffic immediately
	status, body, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "still alive", "stream": false}, nil)
	if status != 200 {
		t.Fatalf("responses after models failure status=%d body=%s", status, body)
	}
	for _, a := range g.adminAccounts(t) {
		until, _ := a["upstreamCooldownUntil"].(string)
		if until != "" && !strings.HasPrefix(until, "0001-") {
			t.Fatalf("account cooled down by models failure: %v", a)
		}
	}
}

func TestSessionAffinity(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"), account("ok2", "tok-ok2"))
	mark := fake.mark()
	headers := map[string]string{"X-Pi-Codex-Session": "affinity-test"}
	for i := 0; i < 2; i++ {
		status, _, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": false}, headers)
		if status != 200 {
			t.Fatalf("affinity request status=%d", status)
		}
	}
	distinct := map[string]bool{}
	count := 0
	for _, r := range fake.since(mark) {
		if r.Path == "/v1/responses" {
			distinct[tokOf(r.Auth)] = true
			count++
		}
	}
	if count < 2 || len(distinct) != 1 {
		t.Fatalf("session not pinned: distinct=%v count=%d", distinct, count)
	}
}

func TestAccountFailureReasons(t *testing.T) {
	g := startGateway(t, newFakeUpstream(t))
	g.importAccounts(t, account("closed", "tok-deactivated"), account("plan", "tok-ineligible"), account("edge", "tok-edge"))
	status, _, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x"}, nil)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", status)
	}
	want := map[string]string{"closed": "account_deactivated", "plan": "subscription_sharing_user_not_eligible", "edge": "edge_challenge"}
	journal, _ := g.call(t, http.MethodGet, "/admin/api/usage?range=today", "", nil, 200)
	if bytes.Contains(journal, []byte("private details")) {
		t.Fatal("account error message leaked into usage")
	}
	for _, a := range g.adminAccounts(t) {
		label := a["label"].(string)
		reason := fmt.Sprint(a["upstreamCooldownReason"])
		if !strings.Contains(reason, strings.ReplaceAll(want[label], "_", " ")) || strings.Contains(reason, "private details") {
			t.Errorf("%s cooldown reason = %q", label, reason)
		}
		if !bytes.Contains(journal, []byte(`"reason":"`+want[label]+`"`)) {
			t.Errorf("missing %s reason in usage", label)
		}
		delete(want, label)
	}
	if len(want) != 0 {
		t.Fatalf("missing accounts: %v", want)
	}
}

func TestIneligibleAccountFailsOver(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("bad", "tok-ineligible"), account("ok", "tok-ok"))
	// LRU ordering between two never-used accounts is random, but after one
	// priming request the bad account is guaranteed to be the least-recently
	// used, so across two requests it must be hit and fail over exactly once.
	mark := fake.mark()
	for i := 0; i < 2; i++ {
		status, body, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": false}, nil)
		if status != 200 {
			t.Fatalf("request %d status=%d body=%s", i, status, body)
		}
	}
	sawBad := false
	for _, r := range fake.since(mark) {
		if r.Path == "/v1/responses" && tokOf(r.Auth) == "tok-ineligible" {
			sawBad = true
		}
	}
	if !sawBad {
		t.Fatal("expected the ineligible account to be tried across the requests")
	}
	for _, a := range g.adminAccounts(t) {
		if a["label"] == "bad" {
			untilStr, _ := a["upstreamCooldownUntil"].(string)
			until, err := time.Parse(time.RFC3339Nano, untilStr)
			if err != nil {
				t.Fatalf("bad account has no cooldown: %v", a)
			}
			remaining := time.Until(until)
			if remaining < 25*time.Minute || remaining > 31*time.Minute {
				t.Fatalf("cooldown=%v want ~30min", remaining)
			}
		}
	}
}

func TestEdgeBlockedAccountFailsOver(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("edge", "tok-edge"), account("ok", "tok-ok"))
	headers := map[string]string{"Session-Id": "edge-failover-test"}
	for i := 0; i < 2; i++ {
		status, body, _ := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": false}, headers)
		if status != 200 {
			t.Fatalf("request %d status=%d body=%s", i, status, body)
		}
	}
	seenEdge := false
	for _, r := range fake.responsesRequests() {
		if tokOf(r.Auth) == "tok-edge" {
			seenEdge = true
		}
	}
	if !seenEdge {
		t.Fatal("edge account was never tried upstream")
	}
	edgeCooled := false
	for _, a := range g.adminAccounts(t) {
		if a["label"] == "edge" {
			until, _ := a["upstreamCooldownUntil"].(string)
			if until != "" && !strings.HasPrefix(until, "0001-") {
				edgeCooled = true
			}
		}
	}
	if !edgeCooled {
		t.Fatal("edge-blocked account has no upstream cooldown")
	}

	// with only the blocked account, clients must get JSON, never the raw
	// Cloudflare HTML page
	fresh := newFakeUpstream(t)
	g2 := startGateway(t, fresh)
	g2.importAccounts(t, account("edge", "tok-edge"))
	status, body, header := g2.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": false}, nil)
	if status != http.StatusServiceUnavailable || header.Get("Retry-After") == "" || !bytes.Contains(body, []byte("no_available_account")) {
		t.Fatalf("lone edge account status=%d body=%s", status, body)
	}
	if ct := header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("content-type=%q want json", ct)
	}
	if strings.Contains(string(body), "<html") {
		t.Fatalf("response leaked HTML: %s", body)
	}
}

func TestPoolExhaustedErrors(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	// Each account burns into cooldown after its first 429, so import one
	// fresh quota account per stream mode; LRU selection picks the unused one.
	g.importAccounts(t, account("quota-a", "tok-quota"))
	for i, stream := range []bool{false, true} {
		if i == 1 {
			g.importAccounts(t, account("quota-b", "tok-quota"))
		}
		status, body, header := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": stream}, nil)
		if status != 429 {
			t.Fatalf("stream=%v status=%d want 429 body=%s", stream, status, body)
		}
		if !strings.Contains(string(body), "subscription_sharing_usage_limit_exceeded") {
			t.Fatalf("stream=%v body not verbatim: %s", stream, body)
		}
		if header.Get("Retry-After") == "" {
			t.Fatalf("stream=%v missing Retry-After", stream)
		}
	}

	// now the only account is cooling: 503 no_available_account + Retry-After
	for _, stream := range []bool{false, true} {
		status, body, header := g.post(t, "/v1/responses", map[string]any{"model": "gpt-5.1", "input": "x", "stream": stream}, nil)
		if status != 503 {
			t.Fatalf("stream=%v status=%d want 503 body=%s", stream, status, body)
		}
		if !strings.Contains(string(body), "no_available_account") {
			t.Fatalf("stream=%v wrong body: %s", stream, body)
		}
		if header.Get("Retry-After") == "" {
			t.Fatalf("stream=%v missing Retry-After on 503", stream)
		}
	}
}

func webJWT(sig string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1900000000}`))
	return "eyJhbGciOiJSUzI1NiJ9." + payload + "." + sig
}

func adminMutate(t *testing.T, g *gateway, method, path, payload string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, g.base+path, strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestWebQuotaRefreshErrorsAndConcurrency(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	accounts := []map[string]any{account("cf", "tok-cf")}
	for i := 1; i <= 4; i++ {
		accounts = append(accounts, account(fmt.Sprintf("ok%d", i), fmt.Sprintf("tok-ok%d", i)))
	}
	g.importAccounts(t, accounts...)

	ids := map[string]string{}
	for _, a := range g.adminAccounts(t) {
		label, _ := a["label"].(string)
		id, _ := a["id"].(string)
		ids[label] = id
	}
	bind := func(label, sig string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"webSessionToken": webJWT(sig)})
		status, body := adminMutate(t, g, "PATCH", "/admin/api/accounts/"+ids[label], string(payload))
		if status != 200 {
			t.Fatalf("bind %s status=%d body=%s", label, status, body)
		}
	}
	bind("cf", "web-cf")
	for i := 1; i <= 4; i++ {
		bind(fmt.Sprintf("ok%d", i), fmt.Sprintf("web-ok%d", i))
	}

	// (a) single refresh surfaces the Cloudflare challenge detail as JSON 424
	status, body := adminMutate(t, g, "POST", "/admin/api/accounts/"+ids["cf"]+"/quota", `{}`)
	if status != 424 {
		t.Fatalf("single refresh status=%d want 424 body=%s", status, body)
	}
	if !strings.Contains(string(body), "Cloudflare challenge") {
		t.Fatalf("single refresh missing challenge detail: %s", body)
	}
	if strings.Contains(string(body), "<html") {
		t.Fatalf("single refresh leaked HTML body: %s", body)
	}

	// (b) refresh-all runs concurrently: 4 OK accounts sleeping 1s each plus
	// the failing one must finish well under the ~4s sequential time
	start := time.Now()
	status, body = adminMutate(t, g, "POST", "/admin/api/accounts/quota-refresh", `{}`)
	elapsed := time.Since(start)
	if status != 200 {
		t.Fatalf("refresh-all status=%d body=%s", status, body)
	}
	var result struct {
		Refreshed int `json:"refreshed"`
		Results   []struct {
			AccountID string `json:"accountId"`
			OK        bool   `json:"ok"`
			Error     string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("refresh-all decode: %v: %s", err, body)
	}
	if result.Refreshed != 4 {
		t.Fatalf("refreshed=%d want 4: %s", result.Refreshed, body)
	}
	cfEntry := -1
	for i, entry := range result.Results {
		if entry.AccountID == ids["cf"] {
			cfEntry = i
		}
	}
	if cfEntry < 0 {
		t.Fatalf("cf account missing from results: %s", body)
	}
	entry := result.Results[cfEntry]
	if entry.OK || !strings.Contains(entry.Error, "Cloudflare challenge") {
		t.Fatalf("cf entry wrong: %+v", entry)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("refresh-all took %v, want < 3s (concurrent)", elapsed)
	}
}

func TestWebSessionCookieRenewal(t *testing.T) {
	fake := newFakeUpstream(t)
	// credential exports require a configured admin password, so this gateway
	// runs with one and every admin call below authenticates
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pi.env"), []byte("PI_CODEX_ADMIN_PASSWORD=test-admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := startGatewayIn(t, fake, dir)
	authed := func(method, path, payload string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, g.base+path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer test-admin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}
	importPayload, _ := json.Marshal(map[string]any{"accounts": []map[string]any{account("web", "tok-web")}})
	if status, body := authed("POST", "/admin/api/accounts/import", string(importPayload)); status != 200 {
		t.Fatalf("import status=%d body=%s", status, body)
	}
	var accountID string
	{
		status, body := authed("GET", "/admin/api/accounts", "")
		if status != 200 {
			t.Fatalf("accounts status=%d body=%s", status, body)
		}
		var out struct {
			Accounts []map[string]any `json:"accounts"`
		}
		if err := json.Unmarshal(body, &out); err != nil || len(out.Accounts) != 1 {
			t.Fatalf("accounts decode: %v: %s", err, body)
		}
		accountID, _ = out.Accounts[0]["id"].(string)
	}
	patch := func(input string) (int, []byte) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"webSessionToken": input, "fetchQuota": true})
		return authed("PATCH", "/admin/api/accounts/"+accountID, string(payload))
	}
	quotaError := func(body []byte) string {
		t.Helper()
		var out struct {
			Account    map[string]any `json:"account"`
			QuotaError string         `json:"quotaError"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("patch decode: %v: %s", err, body)
		}
		return out.QuotaError
	}
	exportedCookie := func() string {
		t.Helper()
		status, body := authed("GET", "/admin/api/accounts/export?full=true&id="+accountID, "")
		if status != 200 {
			t.Fatalf("export status=%d body=%s", status, body)
		}
		var out struct {
			Accounts []map[string]any `json:"accounts"`
		}
		if err := json.Unmarshal(body, &out); err != nil || len(out.Accounts) != 1 {
			t.Fatalf("export decode: %v: %s", err, body)
		}
		cookie, _ := out.Accounts[0]["webSessionCookie"].(string)
		return cookie
	}

	// 1. expired access token + good cookie: 401 -> renew -> retry succeeds,
	// and the rotated cookie from the JSON is stored
	sessionJSON := `{"accessToken":"` + webJWT("web-expired") + `","sessionToken":"st-good","account":{"id":"acct-web"}}`
	status, body := patch(sessionJSON)
	if status != 200 {
		t.Fatalf("patch status=%d body=%s", status, body)
	}
	if msg := quotaError(body); msg != "" {
		t.Fatalf("unexpected quotaError: %q", msg)
	}
	var patched struct {
		Account map[string]any `json:"account"`
	}
	if err := json.Unmarshal(body, &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Account["hasWebSessionCookie"] != true {
		t.Fatalf("hasWebSessionCookie missing: %s", body)
	}
	if patched.Account["quota"] == nil {
		t.Fatalf("quota snapshot missing after renewal retry: %s", body)
	}
	if got := exportedCookie(); got != "st-rotated" {
		t.Fatalf("stored cookie=%q want st-rotated", got)
	}

	// 2. Pasting just the Cookie value renews before the first fetch. The rotated
	// cookie arrives chunked via Set-Cookie
	status, body = patch(fakeWebLoginCookie)
	if status != 200 {
		t.Fatalf("patch2 status=%d body=%s", status, body)
	}
	if msg := quotaError(body); msg != "" {
		t.Fatalf("unexpected quotaError: %q", msg)
	}
	if got := exportedCookie(); got != "st-chunk" {
		t.Fatalf("stored cookie=%q want st-chunk", got)
	}
	fake.mu.Lock()
	lastCookie := fake.lastSessionCookie
	fake.mu.Unlock()
	if lastCookie != fakeWebLoginCookie {
		t.Fatal("session endpoint did not receive the pasted Cookie value")
	}
	if status, body := authed("POST", "/admin/api/accounts/"+accountID+"/quota", "{}"); status != 200 {
		t.Fatalf("repeat refresh status=%d body=%s", status, body)
	}

	// 3. dead cookie: renewal fails with an actionable error
	status, body = patch(`__Secure-next-auth.session-token=st-dead`)
	if status != 200 {
		t.Fatalf("patch3 status=%d body=%s", status, body)
	}
	if msg := quotaError(body); !strings.Contains(msg, "login cookie expired") {
		t.Fatalf("quotaError=%q want login-cookie-expired detail", msg)
	}
	if !bytes.Contains(body, []byte(`"webBindingSaved":false`)) || exportedCookie() != "st-chunk" {
		t.Fatal("failed replacement overwrote the previously verified binding")
	}
	if err := g.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = g.cmd.Wait()
	fake.mu.Lock()
	fake.expireRenewedToken = true
	fake.mu.Unlock()
	g = startGatewayIn(t, fake, dir)
	if status, body := authed("POST", "/admin/api/accounts/"+accountID+"/quota", "{}"); status != 200 {
		t.Fatalf("refresh after restart status=%d body=%s", status, body)
	}
	if exportedCookie() != "st-next" {
		t.Fatal("renewal after restart did not persist the next rotated cookie")
	}

	// A still-valid access token can query usage even if the Cookie is dead.
	payload := fmt.Appendf(nil, `{"exp":%d}`, time.Now().Add(30*time.Minute).Unix())
	validWebToken := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".still-valid"
	sessionJSON = fmt.Sprintf(`{"accessToken":%q,"sessionToken":"st-dead"}`, validWebToken)
	if status, body := patch(sessionJSON); status != 200 || quotaError(body) != "" {
		t.Fatalf("valid access token could not query quota: status=%d body=%s", status, body)
	}
	if status, body := patch(webJWT("replacement")); status != 200 || quotaError(body) != "" {
		t.Fatalf("token-only replacement failed: status=%d body=%s", status, body)
	}
	if got := exportedCookie(); got != "" {
		t.Fatal("token-only replacement retained the previous Cookie")
	}
}

func TestCrossOriginAdminMutationRejected(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	payload, _ := json.Marshal(map[string]any{"accounts": []any{}})
	req, _ := http.NewRequest("POST", g.base+"/admin/api/accounts/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin status=%d want 403", resp.StatusCode)
	}
	// same-origin origin header passes the CSRF check
	req, _ = http.NewRequest("POST", g.base+"/admin/api/accounts/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", g.base)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == 403 {
		t.Fatal("same-origin request rejected")
	}
	// cross-site fetch metadata rejected even without Origin
	req, _ = http.NewRequest("POST", g.base+"/admin/api/accounts/import", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-site fetch status=%d want 403", resp.StatusCode)
	}
}

func TestVisionInputTranslation(t *testing.T) {
	fake := newFakeUpstream(t)
	g := startGateway(t, fake)
	g.importAccounts(t, account("ok", "tok-ok"))

	messages := []any{
		map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "what is this"},
			map[string]any{"type": "image_url", "image_url": "https://example.com/cat.png"},
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,aGVsbG8=", "detail": "high"}},
			map[string]any{"type": "file", "file": map[string]any{"file_data": "data:application/pdf;base64,AAAA", "filename": "doc.pdf"}},
		}},
	}
	status, body, _ := g.post(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": messages, "stream": false}, nil)
	if status != 200 {
		t.Fatalf("vision status=%d body=%s", status, body)
	}
	requests := fake.responsesRequests()
	upstream := requests[len(requests)-1]
	input := upstream.Body["input"].([]any)
	content := input[0].(map[string]any)["content"].([]any)
	var images, files []map[string]any
	for _, raw := range content {
		part := raw.(map[string]any)
		switch part["type"] {
		case "input_image":
			images = append(images, part)
		case "input_file":
			files = append(files, part)
		}
	}
	if len(images) != 2 {
		t.Fatalf("expected 2 input_image parts: %s", upstream.Raw)
	}
	if images[0]["image_url"] != "https://example.com/cat.png" || images[0]["detail"] != "auto" {
		t.Fatalf("string image_url part wrong: %v", images[0])
	}
	if images[1]["image_url"] != "data:image/png;base64,aGVsbG8=" || images[1]["detail"] != "high" {
		t.Fatalf("object image_url part wrong: %v", images[1])
	}
	if len(files) != 1 || files[0]["file_data"] != "data:application/pdf;base64,AAAA" || files[0]["filename"] != "doc.pdf" {
		t.Fatalf("file part wrong: %v", files)
	}

	// tool message carrying an image array must produce array output
	toolMessages := []any{
		map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "call_1", "type": "function", "function": map[string]any{"name": "snap", "arguments": "{}"}}}},
		map[string]any{"role": "tool", "tool_call_id": "call_1", "content": []any{
			map[string]any{"type": "text", "text": "screenshot follows"},
			map[string]any{"type": "image_url", "image_url": "data:image/png;base64,c2NyZWVu"},
		}},
	}
	status, body, _ = g.post(t, "/v1/chat/completions", map[string]any{"model": "gpt-5.1", "messages": toolMessages, "stream": false}, nil)
	if status != 200 {
		t.Fatalf("tool vision status=%d body=%s", status, body)
	}
	upstream = fake.responsesRequests()[len(fake.responsesRequests())-1]
	input = upstream.Body["input"].([]any)
	var fco map[string]any
	for _, raw := range input {
		item := raw.(map[string]any)
		if item["type"] == "function_call_output" {
			fco = item
		}
	}
	if fco == nil {
		t.Fatalf("function_call_output missing: %s", upstream.Raw)
	}
	outputItems, isArray := fco["output"].([]any)
	if !isArray {
		t.Fatalf("tool output not array: %s", upstream.Raw)
	}
	kinds := map[string]int{}
	for _, raw := range outputItems {
		kinds[raw.(map[string]any)["type"].(string)]++
	}
	if kinds["input_text"] != 1 || kinds["input_image"] != 1 {
		t.Fatalf("tool output items wrong: %v", outputItems)
	}

	// /v1/responses passthrough leaves input_image items untouched
	status, body, _ = g.post(t, "/v1/responses", map[string]any{
		"model": "gpt-5.1", "stream": false,
		"input": []any{map[string]any{
			"type": "message", "role": "user",
			"content": []any{
				map[string]any{"type": "input_text", "text": "describe"},
				map[string]any{"type": "input_image", "image_url": "data:image/png;base64,cGFzcw=="},
			},
		}},
	}, nil)
	if status != 200 {
		t.Fatalf("passthrough status=%d body=%s", status, body)
	}
	upstream = fake.responsesRequests()[len(fake.responsesRequests())-1]
	if !strings.Contains(upstream.Raw, `"input_image"`) || !strings.Contains(upstream.Raw, "data:image/png;base64,cGFzcw==") {
		t.Fatalf("input_image passthrough mangled: %s", upstream.Raw)
	}
}

// ---------- helpers ----------

func extractOutputText(response map[string]any) string {
	for _, rawItem := range response["output"].([]any) {
		item := rawItem.(map[string]any)
		if item["type"] == "message" {
			var sb strings.Builder
			for _, rawPart := range item["content"].([]any) {
				part := rawPart.(map[string]any)
				if text, ok := part["text"].(string); ok {
					sb.WriteString(text)
				}
			}
			return sb.String()
		}
	}
	return ""
}

func asArray(v any) []any {
	a, _ := v.([]any)
	return a
}

func getWithKey(url, key string) (*http.Response, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	return http.DefaultClient.Do(req)
}
