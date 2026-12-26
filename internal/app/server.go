package app

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/cert-herder/cert-herder/internal/api"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/metrics"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	"github.com/cert-herder/cert-herder/internal/web"
)

// NewHandler builds the HTTP mux: public health + ACME http-01, API key–protected JSON API, then HTMX UI (templ) with scs sessions when auth is enabled.
// Optional authOpts (e.g. [auth.WithLDAPDialer]) apply to the web login form and credential checks.
func NewHandler(cfg config.Config, data AppData, man *manual.Service, tokens port.HTTP01TokenStore, alog *audit.Logger, acme *acmesvc.Service, policy renewal.Policy, authOpts ...auth.MiddlewareOption) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	r.Handle("/metrics", metrics.Handler(data, data, policy))
	r.Get("/.well-known/acme-challenge/{token}", acmeChallenge(tokens))

	r.Route("/api/v1", func(ar chi.Router) {
		ar.Use(apiauth.Middleware(data, alog))
		apiH := &api.Handlers{Repo: data, Audit: alog, Manual: man, ACME: acme, Jobs: data}
		ar.Mount("/", apiH.Routes())
	})

	sessionManager := auth.NewSessionManager(cfg)
	authOptSlice := append([]auth.MiddlewareOption(nil), authOpts...)
	r.Group(func(pr chi.Router) {
		if sessionManager != nil {
			pr.Use(sessionManager.LoadAndSave)
		}
		webH := &web.Handlers{
			Repo:     data,
			Keys:     data,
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
			sr.Post("/web/cert-requests", webH.CreateCertRequest)
			sr.Get("/web/api-keys", webH.ListAPIKeys)
			sr.Post("/web/api-keys", webH.CreateAPIKey)
			sr.Post("/web/api-keys/{id}/revoke", webH.RevokeAPIKey)
		})
	})

	return otelhttp.NewHandler(r, "cert-herder")
}

func acmeChallenge(tokens port.HTTP01TokenStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := chi.URLParam(r, "token")
		if tok == "" {
			http.NotFound(w, r)
			return
		}
		keyAuth, ok := tokens.Get(r.Context(), tok)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(keyAuth)) // #nosec G705 -- plain text
	}
}
