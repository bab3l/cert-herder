package app

import (
	"context"
	"net/http"
	"sync"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/acme"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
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

// Compose wires manual + ACME services, HTTP handler, and background work.
// The returned start function runs that work until its context is cancelled; the function it
// returns then waits for jobs already started.
func Compose(cfg config.Config, st *sqlstore.Store) (http.Handler, func(context.Context) (wait func())) {
	alog := &audit.Logger{Repo: st}
	policy := renewal.NewPolicy(cfg.ACME)
	clk := clock.Real{}
	acmeSvc := &acmesvc.Service{Store: st, Issuer: newIssuers(cfg.ACME, st).build, Audit: alog, Clock: clk, StaleAfter: policy.StaleAfter}
	worker := jobs.NewWorker(st, acmeSvc.JobHandlers(policy.DefaultLead))
	acmeSvc.Wake = worker.Wake
	advisor := &renewal.Advisor{Repo: st, Store: st, CA: &acme.Issuer{UserAgent: cfg.ACME.UserAgent}, Interval: cfg.ACME.RenewalPollInterval, Clock: clk}
	acmeSvc.Advise = advisor.Wake
	h := NewHandler(cfg, st, alog, acmeSvc, policy)
	start := func(ctx context.Context) func() {
		var wg sync.WaitGroup
		wg.Go(func() { worker.Run(ctx) })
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
		wg.Go(func() { advisor.Run(ctx) })
		return wg.Wait
	}
	return h, start
}
