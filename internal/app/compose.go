package app

import (
	"context"
	"net/http"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/httpchallenge"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// AppData is the store surface needed by the HTTP stack (metrics, API keys, cert CRUD).
type AppData interface {
	port.CertRequestRepository
	port.APIKeyRepository
}

// Compose wires manual + ACME services, HTTP handler, and a background renewal starter.
// Call the returned start function with a context that lives for the process lifetime.
func Compose(cfg config.Config, st *sqlstore.Store) (http.Handler, func(context.Context)) {
	man := manual.NewSQLBacked(st)
	tokens := httpchallenge.NewMemoryStore()
	alog := &audit.Logger{Repo: st}
	policy := renewal.NewPolicy(cfg.ACME)
	clk := clock.Real{}
	iss := acme.NewIssuer(st, nil, tokens, st, cfg.ACME)
	acmeSvc := &acmesvc.Service{Repo: st, Issuer: iss, Audit: alog, Clock: clk, StaleAfter: policy.StaleAfter}
	h := NewHandler(cfg, st, man, tokens, alog, acmeSvc, policy)
	start := func(ctx context.Context) {
		go (&renewal.Scheduler{
			Repo:    st,
			Renewer: acmeSvc,
			Cfg:     cfg.ACME,
			Policy:  policy,
			Clock:   clk,
		}).Run(ctx)
	}
	return h, start
}
