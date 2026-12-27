package web

//go:generate go run github.com/a-h/templ/cmd/templ@v0.3.1118 generate .

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/alexedwards/scs/v2"

	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Handlers serves HTMX-friendly HTML for interactive management.
type Handlers struct {
	Stores   port.Stores
	Audit    *audit.Logger
	Session  *scs.SessionManager
	AuthCfg  config.AuthConfig
	AuthOpts []auth.MiddlewareOption
	// Limiter restricts failed logins; nil means no limit.
	Limiter *auth.LoginLimiter
	// DevMode permits plain HTTP addresses.
	DevMode bool
}

const maxFormBody = 64 << 10

// begin authorizes the signed-in user, as the API does, and reads the form. It returns nil after
// answering a request that must not continue.
func (h *Handlers) begin(w http.ResponseWriter, r *http.Request, perm apiauth.Permission) port.TenantStore {
	p, err := apiauth.Authorize(r.Context(), perm)
	if err != nil {
		http.Error(w, "You are not allowed to do that", http.StatusForbidden)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return nil
	}
	return h.Stores.Tenant(p.TenantID)
}

// fail explains errors the user can correct. Others may contain internal details, so they go to the
// log only.
func fail(w http.ResponseWriter, r *http.Request, err error) {
	var invalid domain.InvalidError
	switch {
	case errors.As(err, &invalid):
		http.Error(w, invalid.Error(), http.StatusBadRequest)
	case errors.Is(err, port.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, port.ErrExists):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		slog.ErrorContext(r.Context(), "web request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
	}
}

func (h *Handlers) audit(r *http.Request, action domain.AuditAction, resource, id string, details map[string]string) {
	p, _ := auth.Principal(r.Context())
	_ = h.Audit.Log(r.Context(), p.TenantID, domain.AuditEvent{
		Actor: p.Actor, Action: action, ResourceType: resource, ResourceID: id, Details: details,
	})
}

// Index renders the list of certificates.
func (h *Handlers) Index(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	store := h.begin(w, r, apiauth.CertificatesRead)
	if store == nil {
		return
	}
	list, err := store.ListCertificates(ctx)
	if err != nil {
		fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	sessionAuth := h.AuthCfg.Mode != "disabled"
	if err := IndexPage(list, auth.Actor(ctx), sessionAuth).Render(ctx, w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// CreateCertificate handles HTMX and plain form posts for new certificates.
func (h *Handlers) CreateCertificate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	store := h.begin(w, r, apiauth.CertificatesWrite)
	if store == nil {
		return
	}
	var names []string
	for d := range strings.SplitSeq(r.FormValue("domains"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			names = append(names, d)
		}
	}
	cert := domain.Certificate{
		Name:           strings.TrimSpace(r.FormValue("name")),
		ProviderKind:   domain.ProviderKind(strings.TrimSpace(r.FormValue("provider_kind"))),
		ACMEProvider:   domain.ACMEProviderName(strings.TrimSpace(r.FormValue("acme_provider"))),
		ChallengeType:  domain.ChallengeType(strings.TrimSpace(r.FormValue("challenge_type"))),
		Status:         domain.StatusDraft,
		RenewalEnabled: true,
	}
	err := domain.CheckObjectName(cert.Name)
	if err == nil {
		cert.Domains, err = domain.NormalizeNames(names)
	}
	if err == nil {
		err = cert.ValidateSettings(h.DevMode)
	}
	if err == nil {
		err = store.CreateCertificate(ctx, &cert)
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	h.audit(r, domain.AuditCertCreate, "certificate", cert.ID.String(), map[string]string{"name": cert.Name, "source": "web"})
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := CertRowsPartial([]domain.Certificate{cert}).Render(ctx, w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
