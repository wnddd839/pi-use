package quota

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLiveUsageRejectsNullMissingRateLimitAndNonFiniteNumbers(t *testing.T) {
	for name, body := range map[string]string{
		"null":         `null`,
		"missing":      `{"plan_type":"plus"}`,
		"empty":        `{"rate_limit":{}}`,
		"nan":          `{"rate_limit":{"allowed":true,"primary_window":{"used_percent":"NaN"}}}`,
		"inf":          `{"rate_limit":{"allowed":true,"primary_window":{"used_percent":"+Inf"}}}`,
		"nan reset_at": `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":1,"reset_at":"NaN"}}}`,
		"inf reset_at": `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":1,"reset_at":"+Inf"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			if _, err := NewClient(server.URL).Fetch(context.Background(), WebToken{AccessToken: "token"}, ""); err == nil {
				t.Fatalf("invalid live usage body was accepted: %s", body)
			}
		})
	}
}
