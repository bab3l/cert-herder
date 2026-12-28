package app

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/cert-herder/cert-herder/internal/api"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	"github.com/cert-herder/cert-herder/internal/service/importer"
	"github.com/cert-herder/cert-herder/internal/telemetry"
	"github.com/cert-herder/cert-herder/internal/web"
)

// Limits for uploaded PKCS#12 files, which can be made to occupy a CPU core without end.
const (
	maxPFXProcesses       = 2
	maxPFXProcessesTenant = 1
	pfxTimeLimit          = 5 * time.Second
)

// NewHandler builds the HTTP mux: public health + ACME http-01, API key–protected JSON API, then HTMX UI (templ) with scs sessions when auth is enabled.
// Optional authOpts (e.g. [auth.WithLDAPDialer]) apply to the web login form and credential checks.
func NewHandler(cfg config.Config, data AppData, alog *audit.Logger, acme *acmesvc.Service, deliveries *delivery.Service, policy renewal.Policy, authOpts ...auth.MiddlewareOption) http.Handler {
	return newRouter(cfg, data, alog, acme, deliveries, policy, authOpts...)
}

func newRouter(cfg config.Config, data AppData, alog *audit.Logger, acme *acmesvc.Service, deliveries *delivery.Service, policy renewal.Policy, authOpts ...auth.MiddlewareOption) chi.Router {
	r := chi.NewRouter()
	r.Use(limitBodyTime)
	r.Use(record)
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if cfg.MetricsListenAddr == "" {
		r.Handle("/metrics", telemetry.MetricsHandler())
	}
	cas := newCA(cfg, data)
	r.Get(ca.CRLPath+"{name}", serveCRL(data.GetCRL))
	r.Head(ca.CRLPath+"{name}", serveCRL(data.GetCRL))
	r.Get("/.well-known/acme-challenge/{token}", acmeChallenge(data.HTTP01Answer))

	var apiRoutes http.Handler
	r.Route("/api/v1", func(ar chi.Router) {
		ar.Use(apiauth.Middleware(data, alog))
		apiH := &api.Handlers{Stores: data, Tenants: data, Audit: alog, ACME: acme, Delivery: deliveries, DevMode: cfg.DevMode, CA: cas}
		pfx := pfxproc.New(maxPFXProcesses, maxPFXProcessesTenant, pfxTimeLimit)
		apiH.Import = &importer.Service{
			PFX:    func(t domain.TenantID) certimport.PFXProcess { return pfx.For(string(t)) },
			Stored: deliveries.VersionStored, Audit: alog,
		}
		apiRoutes = apiH.Routes()
		ar.Mount("/", apiRoutes)
	})

	webH := &web.Handlers{
		API: apiRoutes, Stores: data, Audit: alog, Session: auth.NewSessionManager(cfg), AuthCfg: cfg.Auth, AuthOpts: authOpts,
		Limiter: auth.NewLoginLimiter(cfg.TrustedProxies...), PublicURL: cfg.PublicURL, RenewalLead: policy.DefaultLead,
	}
	webH.Mount(r)

	return r
}

func acmeChallenge(answer func(context.Context, string) (string, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := chi.URLParam(r, "token")
		if tok == "" {
			http.NotFound(w, r)
			return
		}
		keyAuth, ok := answer(r.Context(), tok)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(keyAuth)) // #nosec G705 -- plain text
	}
}
