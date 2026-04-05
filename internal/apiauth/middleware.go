package apiauth

import (
	"errors"
	"net/http"
	"strings"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// Middleware requires a valid API key via Authorization: Bearer or X-API-Key.
func Middleware(repo port.APIKeyRepository, alog *audit.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := extractAPIKey(r)
			if raw == "" {
				http.Error(w, "missing API key", http.StatusUnauthorized)
				return
			}
			p, err := repo.ValidateAPIKey(r.Context(), raw)
			if err != nil {
				if errors.Is(err, sqlstore.ErrInvalidAPIKey) {
					if alog != nil {
						_ = alog.Log(r.Context(), domain.AuditEvent{
							Actor:        "unknown",
							Action:       domain.AuditAPIKeyAuthFail,
							ResourceType: "http",
							ResourceID:   r.URL.Path,
						})
					}
					http.Error(w, "invalid API key", http.StatusUnauthorized)
					return
				}
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			actor := "apikey:" + p.Name
			next.ServeHTTP(w, r.WithContext(auth.WithActor(r.Context(), actor)))
		})
	}
}

func extractAPIKey(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("X-API-Key")); h != "" {
		return h
	}
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 6 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}
