// Package apiauth authenticates API callers and decides what they may do.
package apiauth

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"

	"github.com/bab3l/cert-herder/internal/api/apierr"
	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/bcryptgate"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

// Middleware requires a valid API key via Authorization: Bearer or X-API-Key.
// trusted are the networks of reverse proxies; see [auth.ClientAddr].
//
// Refusals are only counted, and do not lead to other answers: clients behind one proxy can have one address, and
// a wrong key of one of them must not stop the others.
func Middleware(creds port.CredentialValidator, alog *audit.Logger, trusted ...netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := extractAPIKey(r)
			if raw == "" {
				apierr.Write(w, apierr.ErrUnauthenticated)
				return
			}
			p, err := creds.ValidateCredential(r.Context(), raw)
			if errors.Is(err, port.ErrInvalidCredential) {
				telemetry.Refused(r.Context(), "api_key")
				alog.Refused(r.Context(), domain.AuditCredentialAuthFail, auth.ClientNetwork(r, trusted), "", r.URL.Path)
				apierr.Write(w, apierr.ErrUnauthenticated)
				return
			}
			if r.Context().Err() != nil {
				return // nobody waits for the answer
			}
			if errors.Is(err, bcryptgate.ErrBusy) {
				w.Header().Set("Retry-After", "2")
				apierr.Write(w, apierr.New(http.StatusServiceUnavailable, "busy", "too many API keys are being checked; try again in a moment"))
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
