// Package apiauth authenticates API callers and decides what they may do.
package apiauth

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Middleware requires a valid API key via Authorization: Bearer or X-API-Key.
func Middleware(creds port.CredentialValidator, alog *audit.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := extractAPIKey(r)
			if raw == "" {
				apierr.Write(w, apierr.ErrUnauthenticated)
				return
			}
			p, err := creds.ValidateCredential(r.Context(), raw)
			if errors.Is(err, port.ErrInvalidCredential) {
				// The caller is unknown, so this goes to the tenant that runs the service.
				_ = alog.Log(r.Context(), domain.DefaultTenant, domain.AuditEvent{
					Actor:        "unknown",
					Action:       domain.AuditCredentialAuthFail,
					ResourceType: "http",
					ResourceID:   r.URL.Path,
				})
				apierr.Write(w, apierr.ErrUnauthenticated)
				return
			}
			if err != nil {
				slog.ErrorContext(r.Context(), "validate API key", "error", err)
				apierr.Write(w, apierr.ErrInternal)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), *p)))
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
