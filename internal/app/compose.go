package app

import (
	"context"
	"maps"
	"net/http"
	"sync"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// AppData is the store surface needed by the HTTP stack.
type AppData interface {
	port.Stores
	port.CredentialValidator
	port.TenantRepository
	port.SystemRepository
	port.JobRunner
	// HTTP01Answer finds the answer to an HTTP-01 challenge of any tenant.
	HTTP01Answer(ctx context.Context, token string) (string, bool)
}

// issuers returns each tenant's ACME issuer. The credentials in the environment belong to whoever runs
// this installation, so other tenants do not get to order at that account's expense.
func issuers(cfg config.ACMEConfig, st port.Stores) func(domain.TenantID) port.Issuer {
	return func(id domain.TenantID) port.Issuer {
		own := cfg
		if id != domain.DefaultTenant {
			own.EABByDirectory = nil
		}
		t := st.Tenant(id)
		return acme.NewIssuer(nil, t.HTTP01Tokens(), t, own)
	}
}

// Compose wires manual + ACME services, HTTP handler, and background work.
// The returned start function runs that work until its context is cancelled; the function it
// returns then waits for jobs already started.
func Compose(cfg config.Config, st *sqlstore.Store) (http.Handler, func(context.Context) (wait func())) {
	alog := &audit.Logger{Repo: st}
	policy := renewal.NewPolicy(cfg.ACME)
	clk := clock.Real{}
	acmeSvc := &acmesvc.Service{Store: st, Issuer: issuers(cfg.ACME, st), Audit: alog, Clock: clk, StaleAfter: policy.StaleAfter}
	deliveries := delivery.New(st, alog, clk, cfg.DevMode)
	handlers := acmeSvc.JobHandlers(policy.DefaultLead)
	maps.Copy(handlers, deliveries.JobHandlers())
	worker := jobs.NewWorker(st, handlers)
	acmeSvc.Wake = worker.Wake
	deliveries.Wake = worker.Wake
	h := NewHandler(cfg, st, alog, acmeSvc, deliveries, policy)
	start := func(ctx context.Context) func() {
		var wg sync.WaitGroup
		wg.Go(func() { worker.Run(ctx) })
		wg.Go(func() { deliveries.Run(ctx) })
		wg.Go(func() {
			(&renewal.Scheduler{
				Repo:   st,
				Store:  st,
				Jobs:   st,
				Wake:   worker.Wake,
				Cfg:    cfg.ACME,
				Policy: policy,
				Clock:  clk,
			}).Run(ctx)
		})
		return wg.Wait
	}
	return h, start
}
