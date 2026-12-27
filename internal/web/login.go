package web

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// LoginGET renders the sign-in form (only when auth is enabled).
func (h *Handlers) LoginGET(w http.ResponseWriter, r *http.Request) {
	if h.AuthCfg.Mode == "disabled" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := LoginPage(next, "").Render(r.Context(), w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

const maxLoginBody = 64 << 10

// LoginPOST validates credentials and establishes a session.
func (h *Handlers) LoginPOST(w http.ResponseWriter, r *http.Request) {
	if h.Session == nil || h.AuthCfg.Mode == "disabled" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	user := strings.TrimSpace(r.FormValue("username"))
	pass := r.FormValue("password")
	next := safeNext(r.FormValue("next"))
	if h.Limiter != nil && !h.Limiter.Attempt(r, user) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if err := LoginPage(next, "Too many failed attempts. Try again in 15 minutes.").Render(r.Context(), w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	auditRepo := port.AuditRepository(nil)
	if h.Audit != nil {
		auditRepo = h.Audit.Repo
	}
	err := auth.ValidateCredentials(r.Context(), h.AuthCfg, user, pass, auditRepo, h.AuthOpts...)
	if err != nil {
		if errors.Is(err, auth.ErrAuthUnavailable) || errors.Is(err, auth.ErrLDAPDown) || errors.Is(err, auth.ErrLDAPMisconfigured) {
			if h.Limiter != nil {
				h.Limiter.Cancel(r, user)
			}
			// The detail may name internal hosts, so it goes to the log only.
			slog.ErrorContext(r.Context(), "login backend", "error", err)
			http.Error(w, "Sign-in is temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		if err := LoginPage(next, "Invalid username or password.").Render(r.Context(), w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	if h.Limiter != nil {
		h.Limiter.Succeeded(r, user)
	}
	if err := h.Session.RenewToken(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.Session.Put(r.Context(), auth.SessionUserKey, user)
	_ = h.Audit.Log(r.Context(), domain.DefaultTenant, domain.AuditEvent{
		Actor:        user,
		Action:       domain.AuditLoginSuccess,
		ResourceType: "http",
		ResourceID:   "/web/login",
	})
	http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next comes from safeNext
}

// LogoutPOST clears the session cookie.
func (h *Handlers) LogoutPOST(w http.ResponseWriter, r *http.Request) {
	if h.Session == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.Session.Destroy(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/web/login", http.StatusSeeOther)
}

// safeNext allows only paths on this site. Browsers read a backslash as a slash and drop control
// characters, so either could turn a path into another host.
func safeNext(v string) string {
	bad := strings.ContainsFunc(v, func(c rune) bool { return c == '\\' || c < ' ' || c == 0x7f })
	if bad || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") {
		return "/"
	}
	return v
}
