package web

import (
	"embed"
	"html/template"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

//go:embed templates/*.gohtml
var tmplFS embed.FS

// Handlers serves HTMX-friendly HTML for interactive management.
type Handlers struct {
	Repo  port.CertRequestRepository
	Audit *audit.Logger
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
	t, err := template.ParseFS(tmplFS, "templates/*.gohtml")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = t.ExecuteTemplate(w, "index.gohtml", map[string]any{"Requests": list})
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
		Name:          name,
		ProviderKind:  pk,
		ACMEProvider:  domain.ACMEProviderName(strings.TrimSpace(r.FormValue("acme_provider"))),
		ChallengeType: domain.ChallengeType(strings.TrimSpace(r.FormValue("challenge_type"))),
		Domains:       domains,
		Status:        domain.StatusDraft,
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
		t, err := template.ParseFS(tmplFS, "templates/*.gohtml")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = t.ExecuteTemplate(w, "rows_partial", map[string]any{"Requests": []domain.CertRequest{req}})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
