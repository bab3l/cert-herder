package app

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/cert-herder/cert-herder/internal/api"
	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/httpchallenge"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/web"
)

// NewHandler builds the HTTP mux: public health + ACME http-01, then authenticated API and UI.
// Optional authOpts (e.g. [auth.WithLDAPDialer]) are forwarded to [auth.Middleware] for tests.
func NewHandler(cfg config.Config, st *sqlstore.Store, man *manual.Service, tokens *httpchallenge.MemoryStore, alog *audit.Logger, authOpts ...auth.MiddlewareOption) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	r.Get("/.well-known/acme-challenge/{token}", acmeChallenge(tokens))

	r.Group(func(pr chi.Router) {
		pr.Use(auth.Middleware(cfg.Auth, st, authOpts...))
		apiH := &api.Handlers{Repo: st, Audit: alog, Manual: man}
		pr.Mount("/api/v1", apiH.Routes())
		webH := &web.Handlers{Repo: st, Audit: alog}
		pr.Get("/", webH.Index)
		pr.Post("/web/cert-requests", webH.CreateCertRequest)
	})

	return otelhttp.NewHandler(r, "cert-herder")
}

func acmeChallenge(tokens *httpchallenge.MemoryStore) http.HandlerFunc {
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
		_, _ = w.Write([]byte(keyAuth))
	}
}
