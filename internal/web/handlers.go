package web

//go:generate go run github.com/a-h/templ/cmd/templ@latest generate .

import (
	"net/http"
	"strings"

	"github.com/alexedwards/scs/v2"
	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Handlers serves HTMX-friendly HTML for interactive management.
type Handlers struct {
	Repo     port.CertRequestRepository
	Keys     port.APIKeyRepository
	Audit    *audit.Logger
	Session  *scs.SessionManager
	AuthCfg  config.AuthConfig
	AuthOpts []auth.MiddlewareOption
	// Limiter restricts failed logins; nil means no limit.
	Limiter *auth.LoginLimiter
}

func (h *Handlers) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/", h.Index)
	r.Post("/cert-requests", h.CreateCertRequest)
	return r
}

// Index renders the certificate request dashboard.
func (h *Handlers) Index(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := h.Repo.ListCertRequests(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	sessionAuth := h.AuthCfg.Mode != "disabled"
	if err := IndexPage(list, auth.Actor(ctx), sessionAuth).Render(ctx, w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// CreateCertRequest handles HTMX and plain form posts for new requests.
func (h *Handlers) CreateCertRequest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	domainsStr := strings.TrimSpace(r.FormValue("domains"))
	pk := domain.ProviderKind(strings.TrimSpace(r.FormValue("provider_kind")))
	if name == "" || domainsStr == "" {
		http.Error(w, "name and domains required", http.StatusBadRequest)
		return
	}
	if pk != domain.ProviderKindACME && pk != domain.ProviderKindManual {
		http.Error(w, "invalid provider", http.StatusBadRequest)
		return
	}
	var domains []string
	for _, d := range strings.Split(domainsStr, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		http.Error(w, "at least one domain required", http.StatusBadRequest)
		return
	}
	req := domain.CertRequest{
		Name:           name,
		ProviderKind:   pk,
		ACMEProvider:   domain.ACMEProviderName(strings.TrimSpace(r.FormValue("acme_provider"))),
		ChallengeType:  domain.ChallengeType(strings.TrimSpace(r.FormValue("challenge_type"))),
		Domains:        domains,
		Status:         domain.StatusDraft,
		RenewalEnabled: true,
	}
	if err := h.Repo.CreateCertRequest(ctx, &req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertCreate,
		ResourceType: "cert_request",
		ResourceID:   req.ID.String(),
		Details:      map[string]string{"name": req.Name, "source": "web"},
	})
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := CertRowsPartial([]domain.CertRequest{req}).Render(ctx, w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
