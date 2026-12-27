// Package server wires the downstream OpenAI-compatible HTTP API, readiness
// endpoints, authentication, request-size limits, and admin routes.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"pi-codex/internal/admin"
	"pi-codex/internal/config"
	"pi-codex/internal/gateway"
	"pi-codex/internal/pool"
)

// Server combines dependencies for the external HTTP surface.
type Server struct {
	Config  config.Config
	Runtime *config.Runtime
	Gateway *gateway.Service
	Admin   *admin.Handler
}

// NewHandler constructs the root HTTP handler.
func NewHandler(cfg config.Config, gatewayService *gateway.Service, adminHandler *admin.Handler) http.Handler {
	return NewHandlerWithRuntime(config.NewRuntime(cfg), gatewayService, adminHandler)
}

// NewHandlerWithRuntime constructs the root handler using hot-reloadable API keys.
func NewHandlerWithRuntime(runtime *config.Runtime, gatewayService *gateway.Service, adminHandler *admin.Handler) http.Handler {
	cfg := runtime.Snapshot()
	s := &Server{Config: cfg, Runtime: runtime, Gateway: gatewayService, Admin: adminHandler}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/readyz", s.readyz)
	mux.HandleFunc("/v1/models", s.withAPIAuth(s.models))
	mux.HandleFunc("/models", s.withAPIAuth(s.models))
	mux.HandleFunc("/v1/models/", s.withAPIAuth(s.model))
	mux.HandleFunc("/models/", s.withAPIAuth(s.model))
	mux.HandleFunc("/v1/responses", s.withAPIAuth(s.responses))
	mux.HandleFunc("/responses", s.withAPIAuth(s.responses))
	mux.HandleFunc("/v1/chat/completions", s.withAPIAuth(s.chatCompletions))
	mux.HandleFunc("/chat/completions", s.withAPIAuth(s.chatCompletions))
	mux.Handle("/admin/api/", adminHandler)
	mux.HandleFunc("/admin", redirectAdmin)
	mux.HandleFunc("/direct-admin", redirectAdmin)
	mux.HandleFunc("/admin/", adminHandler.Index)
	mux.HandleFunc("/direct-admin/", adminHandler.Index)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			adminHandler.Index(w, r)
			return
		}
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "endpoint not found")
	})
	return accessLog(securityHeaders(mux))
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// accessLog records method, path (never the query), status, and duration for
// API traffic and for every failed request, so unsupported client routes and
// upstream rejections are visible in the console.
func accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		path := r.URL.Path
		quiet := path == "/health" || path == "/readyz" || path == "/" || strings.HasPrefix(path, "/admin") || strings.HasPrefix(path, "/direct-admin")
		if quiet && recorder.status < 400 {
			return
		}
		log.Printf("pi-codex: %s %s %d %s", r.Method, path, recorder.status, time.Since(started).Round(time.Millisecond))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func redirectAdmin(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/admin/", http.StatusTemporaryRedirect)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) readyz(w http.ResponseWriter, _ *http.Request) {
	summary := s.Gateway.Pool.Summary()
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":   summary.Healthy > 0,
		"total":   summary.Total,
		"enabled": summary.Enabled,
		"healthy": summary.Healthy,
		"cooling": summary.Cooling,
	})
}

func constantTimeSecret(secret, candidate string) bool {
	if secret == "" || candidate == "" {
		return false
	}
	secretHash := sha256.Sum256([]byte(secret))
	candidateHash := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(secretHash[:], candidateHash[:]) == 1
}

type apiAccess struct {
	id, name  string
	selection pool.Selection
}

func (s *Server) authorizeAPI(r *http.Request) (apiAccess, bool) {
	keys := s.Config.APIKeys
	if s.Runtime != nil {
		keys = s.Runtime.APIKeys()
	}
	root := apiAccess{selection: pool.Selection{Strategy: pool.StrategyLeastUsage}}
	if len(keys) == 0 && s.Admin.SubKeys == nil {
		return root, true
	}
	candidate := r.Header.Get("X-API-Key")
	if authorization := r.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
		candidate = strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	}
	if key, ok := s.Admin.SubKeys.Match(candidate); ok {
		return apiAccess{id: key.ID, name: key.Name, selection: key.Selection()}, true
	}
	allowed := false
	for _, key := range keys {
		if constantTimeSecret(key, candidate) {
			allowed = true
		}
	}
	if allowed {
		root.id = config.KeyID(candidate)
		root.name = "主 Key · " + root.id
	}
	return root, allowed
}

func (s *Server) withAPIAuth(next func(http.ResponseWriter, *http.Request, apiAccess)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		access, ok := s.authorizeAPI(r)
		if !ok {
			writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "invalid or missing API key")
			return
		}
		next(w, r, access)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "JSON encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeOpenAIError(w http.ResponseWriter, status int, errorType, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message, "type": errorType}})
}

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.Config.MaxBodyBytes))
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "http: request body too large") {
			status = http.StatusRequestEntityTooLarge
		}
		writeOpenAIError(w, status, "invalid_request_error", "request body could not be read: "+err.Error())
		return nil, false
	}
	return body, true
}

func sessionMetadata(r *http.Request, body []byte) gateway.ProxyInput {
	input := gateway.ProxyInput{Body: body, UserAgent: r.UserAgent(), ClientRequestID: strings.TrimSpace(r.Header.Get("x-client-request-id"))}
	for _, header := range []string{"X-Pi-Codex-Session", "X-Session-Id", "X-Opencode-Session", "X-Conversation-Id", "Conversation-Id", "Session-Id"} {
		if value := strings.TrimSpace(r.Header.Get(header)); value != "" {
			input.SessionID = value
			return input
		}
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(body, &payload) != nil {
		return input
	}
	var metadata map[string]json.RawMessage
	_ = json.Unmarshal(payload["metadata"], &metadata)
	for _, raw := range []json.RawMessage{payload["prompt_cache_key"], metadata["session_id"]} {
		var value string
		if json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) != "" {
			input.SessionID = strings.TrimSpace(value)
			return input
		}
	}
	input.SessionID = prefixSession(payload)
	if input.SessionID == "" {
		_ = json.Unmarshal(payload["user"], &input.SessionID)
		input.SessionID = strings.TrimSpace(input.SessionID)
	}
	return input
}

// prefixSession uses only instructions and the initial user turn, so adding
// assistant/tool results and more turns does not move a conversation.
func prefixSession(payload map[string]json.RawMessage) string {
	raw := payload["messages"]
	if raw == nil {
		raw = payload["input"]
	}
	var messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(raw, &messages) != nil {
		return ""
	}
	prefix := []json.RawMessage{payload["instructions"], payload["user"]}
	for _, message := range messages {
		switch message.Role {
		case "system", "developer":
			prefix = append(prefix, message.Content)
		case "user":
			if len(message.Content) == 0 || string(message.Content) == "null" {
				return ""
			}
			encoded, _ := json.Marshal(append(prefix, message.Content))
			return "prefix:" + fmt.Sprintf("%x", sha256.Sum256(encoded))
		}
	}
	return ""
}

func (s *Server) modelsForRequest(r *http.Request, access apiAccess) ([]byte, error) {
	if access.selection.Accounts != nil {
		return s.Gateway.ScopedModels(r.Context(), access.selection)
	}
	fresh := r.URL.Query().Get("fresh")
	return s.Gateway.Models(r.Context(), fresh == "1" || fresh == "true")
}

func (s *Server) models(w http.ResponseWriter, r *http.Request, access apiAccess) {
	if r.Method != http.MethodGet {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	body, err := s.modelsForRequest(r, access)
	if err != nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "models could not be loaded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) model(w http.ResponseWriter, r *http.Request, access apiAccess) {
	if r.Method != http.MethodGet {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/v1"), "/models/")
	w.Header().Set("Cache-Control", "private, no-store")
	body, err := s.modelsForRequest(r, access)
	if err != nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "models could not be loaded")
		return
	}
	model, ok := gateway.FindModel(body, id)
	if !ok {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "model not found: "+id)
		return
	}
	writeJSON(w, http.StatusOK, model)
}

func (s *Server) responses(w http.ResponseWriter, r *http.Request, access apiAccess) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	input := sessionMetadata(r, body)
	input.KeyID, input.KeyName, input.Selection = access.id, access.name, access.selection
	s.Gateway.ProxyResponses(r.Context(), w, input)
}

func (s *Server) chatCompletions(w http.ResponseWriter, r *http.Request, access apiAccess) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	input := sessionMetadata(r, body)
	input.KeyID, input.KeyName, input.Selection = access.id, access.name, access.selection
	s.Gateway.ProxyChatCompletions(r.Context(), w, input)
}
