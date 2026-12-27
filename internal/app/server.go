package app

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/cert-herder/cert-herder/internal/api"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/certimport"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/metrics"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	"github.com/cert-herder/cert-herder/internal/service/importer"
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
	return otelhttp.NewHandler(newRouter(cfg, data, alog, acme, deliveries, policy, authOpts...), "cert-herder")
}

func newRouter(cfg config.Config, data AppData, alog *audit.Logger, acme *acmesvc.Service, deliveries *delivery.Service, policy renewal.Policy, authOpts ...auth.MiddlewareOption) chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	r.Handle("/metrics", metrics.Handler(data, data, policy))
	r.Get("/.well-known/acme-challenge/{token}", acmeChallenge(data.HTTP01Answer))

	r.Route("/api/v1", func(ar chi.Router) {
		ar.Use(apiauth.Middleware(data, alog))
		apiH := &api.Handlers{Stores: data, Tenants: data, Audit: alog, ACME: acme, Delivery: deliveries, DevMode: cfg.DevMode}
		pfx := pfxproc.New(maxPFXProcesses, maxPFXProcessesTenant, pfxTimeLimit)
		apiH.Import = &importer.Service{
			PFX:    func(t domain.TenantID) certimport.PFXProcess { return pfx.For(string(t)) },
			Stored: deliveries.VersionStored, Audit: alog,
		}
		ar.Mount("/", apiH.Routes())
	})

	sessionManager := auth.NewSessionManager(cfg)
	authOptSlice := append([]auth.MiddlewareOption(nil), authOpts...)
	r.Group(func(pr chi.Router) {
		if sessionManager != nil {
			pr.Use(sessionManager.LoadAndSave)
		}
		webH := &web.Handlers{
			Stores:   data,
			DevMode:  cfg.DevMode,
			Audit:    alog,
			Session:  sessionManager,
			AuthCfg:  cfg.Auth,
			AuthOpts: authOptSlice,
			Limiter:  auth.NewLoginLimiter(),
		}
		pr.Get("/web/login", webH.LoginGET)
		pr.Post("/web/login", webH.LoginPOST)
		if sessionManager != nil {
			pr.Post("/web/logout", webH.LogoutPOST)
		}
		pr.Group(func(sr chi.Router) {
			sr.Use(auth.WebSessionMiddleware(cfg.Auth, sessionManager))
			sr.Get("/", webH.Index)
			sr.Post("/web/certificates", webH.CreateCertificate)
			sr.Get("/web/api-keys", webH.ListAPIKeys)
			sr.Post("/web/api-keys", webH.CreateAPIKey)
			sr.Post("/web/api-keys/{id}/revoke", webH.RevokeAPIKey)
		})
	})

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
