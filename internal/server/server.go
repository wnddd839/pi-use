// Package server wires the downstream OpenAI-compatible HTTP API, readiness
// endpoints, authentication, request-size limits, and admin routes.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"pi-codex/internal/admin"
	"pi-codex/internal/config"
	"pi-codex/internal/gateway"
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
	return securityHeaders(mux)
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

func (s *Server) apiAuthorized(r *http.Request) bool {
	keys := s.Config.APIKeys
	if s.Runtime != nil {
		keys = s.Runtime.APIKeys()
	}
	if len(keys) == 0 {
		return true
	}
	candidates := make([]string, 0, 2)
	if authorization := r.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
		candidates = append(candidates, strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer ")))
	}
	if key := r.Header.Get("X-API-Key"); key != "" {
		candidates = append(candidates, key)
	}
	allowed := 0
	for _, key := range keys {
		for _, candidate := range candidates {
			if constantTimeSecret(key, candidate) {
				allowed = 1
			}
		}
	}
	return allowed == 1
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.apiAuthorized(r) {
			writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "invalid or missing API key")
			return
		}
		next(w, r)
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
	input := gateway.ProxyInput{Body: body}
	input.SessionID = strings.TrimSpace(r.Header.Get("X-Pi-Codex-Session"))
	if input.SessionID == "" {
		input.SessionID = strings.TrimSpace(r.Header.Get("session-id"))
	}
	input.ClientRequestID = strings.TrimSpace(r.Header.Get("x-client-request-id"))
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return input
	}
	if input.SessionID == "" {
		if value, ok := payload["prompt_cache_key"].(string); ok {
			input.SessionID = value
		}
	}
	if input.SessionID == "" {
		if metadata, ok := payload["metadata"].(map[string]any); ok {
			if value, ok := metadata["session_id"].(string); ok {
				input.SessionID = value
			}
		}
	}
	if input.SessionID == "" {
		if value, ok := payload["user"].(string); ok {
			input.SessionID = value
		}
	}
	return input
}

func (s *Server) models(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	fresh := r.URL.Query().Get("fresh")
	body, err := s.Gateway.Models(r.Context(), fresh == "1" || fresh == "true")
	if err != nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "models could not be loaded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=30")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) responses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	s.Gateway.ProxyResponses(r.Context(), w, sessionMetadata(r, body))
}

func (s *Server) chatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	s.Gateway.ProxyChatCompletions(r.Context(), w, sessionMetadata(r, body))
}
