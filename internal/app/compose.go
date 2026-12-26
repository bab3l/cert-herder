package app

import (
	"context"
	"net/http"
	"sync"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/httpchallenge"
	"github.com/cert-herder/cert-herder/internal/jobs"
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
	port.JobRepository
}

// Compose wires manual + ACME services, HTTP handler, and background work.
// The returned start function runs that work until its context is cancelled; the function it
// returns then waits for jobs already started.
func Compose(cfg config.Config, st *sqlstore.Store) (http.Handler, func(context.Context) (wait func())) {
	man := manual.NewSQLBacked(st)
	tokens := httpchallenge.NewMemoryStore()
	alog := &audit.Logger{Repo: st}
	policy := renewal.NewPolicy(cfg.ACME)
	clk := clock.Real{}
	iss := acme.NewIssuer(nil, tokens, st, cfg.ACME)
	acmeSvc := &acmesvc.Service{Repo: st, Issuer: iss, Audit: alog, Clock: clk, StaleAfter: policy.StaleAfter, Jobs: st}
	worker := jobs.NewWorker(st, acmeSvc.JobHandlers(policy.DefaultLead))
	acmeSvc.Wake = worker.Wake
	h := NewHandler(cfg, st, man, tokens, alog, acmeSvc, policy)
	start := func(ctx context.Context) func() {
		var wg sync.WaitGroup
		wg.Go(func() { worker.Run(ctx) })
		wg.Go(func() {
			(&renewal.Scheduler{
				Repo:   st,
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
