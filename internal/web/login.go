package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/bcryptgate"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

// LoginGET renders the sign-in form (only when auth is enabled).
func (h *Handlers) LoginGET(w http.ResponseWriter, r *http.Request) {
	if h.AuthCfg.Mode == "disabled" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	q := r.URL.Query()
	h.loginForm(w, r, http.StatusOK, loginView{next: safeNext(q.Get("next")), ended: q.Get("ended") != ""})
}

type loginView struct {
	next, user, err string
	ended           bool // the session ended while a form was open
}

func (h *Handlers) loginForm(w http.ResponseWriter, r *http.Request, status int, v loginView) {
	if err := render(w, r, status, loginPage(v)); err != nil {
		slog.ErrorContext(r.Context(), "render login page", "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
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
	user := strings.TrimSpace(r.PostForm.Get("username"))
	pass := r.PostForm.Get("password")
	next := safeNext(r.PostForm.Get("next"))
	refused := func() {
		telemetry.Refused(r.Context(), "web_login")
		h.Audit.Refused(r.Context(), domain.AuditLoginFailure, h.Limiter.Client(r), user, r.URL.Path)
	}
	began := time.Now()
	if h.Limiter != nil && !h.Limiter.Attempt(r, user) {
		refused()
		h.loginForm(w, r, http.StatusTooManyRequests, loginView{next: next, user: user, err: "Too many failed attempts. Try again in 15 minutes."})
		return
	}
	var stamp string
	err := bcryptgate.ErrBusy
	if end, ok := h.Limiter.Begin(r, user); ok {
		defer end()
		stamp, err = auth.ValidateCredentials(r.Context(), h.AuthCfg, user, pass, h.AuthOpts...)
	}
	if errors.Is(err, bcryptgate.ErrBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		if h.Limiter != nil {
			h.Limiter.Cancel(r, user) // the password was not checked
		}
		refused()
		w.Header().Set("Retry-After", "2")
		h.loginForm(w, r, http.StatusServiceUnavailable, loginView{next: next, user: user, err: "Too many people are signing in at the moment, so your password was not checked. Try again in a few seconds."})
		return
	}
	if err != nil {
		if errors.Is(err, auth.ErrAuthUnavailable) || errors.Is(err, auth.ErrLDAPDown) || errors.Is(err, auth.ErrLDAPMisconfigured) {
			if h.Limiter != nil {
				h.Limiter.Cancel(r, user)
			}
			// The detail may name internal hosts, so it goes to the log only.
			slog.ErrorContext(r.Context(), "login backend", "error", err)
			h.loginForm(w, r, http.StatusServiceUnavailable, loginView{next: next, user: user, err: "Signing in does not work at the moment. The reason is in the service's log. Try again later."})
			return
		}
		refused()
		h.Limiter.Delay(began)
		h.loginForm(w, r, http.StatusUnauthorized, loginView{next: next, user: user, err: "Invalid username or password."})
		return
	}
	if h.Limiter != nil {
		h.Limiter.Succeeded(r, user)
	}
	if err := h.Session.RenewToken(r.Context()); err != nil {
		slog.ErrorContext(r.Context(), "web session", "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	h.Session.Put(r.Context(), auth.SessionUserKey, user)
	h.Session.Put(r.Context(), auth.SessionStampKey, stamp)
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
		slog.ErrorContext(r.Context(), "web session", "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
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
