package app

import (
	"context"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/instrument"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/metrics"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
	"github.com/bab3l/cert-herder/internal/provider/vaultpki"
	"github.com/bab3l/cert-herder/internal/renewal"
	"github.com/bab3l/cert-herder/internal/service/acmesvc"
	"github.com/bab3l/cert-herder/internal/service/delivery"
	"github.com/bab3l/cert-herder/internal/service/revocation"
	sqlstore "github.com/bab3l/cert-herder/internal/store/sql"
)

// AppData is the store surface needed by the HTTP stack.
type AppData interface {
	port.Stores
	port.CredentialValidator
	port.TenantRepository
	port.SystemRepository
	port.JobRunner
	port.CRLSource
	// HTTP01Answer finds the answer to an HTTP-01 challenge of any tenant.
	HTTP01Answer(ctx context.Context, token string) (string, bool)
}

// Compose wires manual + ACME services, HTTP handler, and background work.
// The returned start function runs that work until its context is cancelled; the function it
// returns then waits for jobs already started. Call flush last, once no request can come any more: it stores what
// must not be lost, also about jobs that are still running.
func Compose(cfg config.Config, st *sqlstore.Store) (h http.Handler, start func(context.Context) (wait func()), flush func()) {
	return compose(cfg, st, delivery.DefaultInterval)
}

// compose is [Compose] with the time between two searches for missing deliveries.
func compose(cfg config.Config, st *sqlstore.Store, deliveryInterval time.Duration) (h http.Handler, start func(context.Context) (wait func()), flush func()) {
	alog := &audit.Logger{Repo: st}
	policy := renewal.NewPolicy(cfg.ACME)
	clk := clock.Real{}
	deliveries := delivery.New(st, alog, clk, cfg.DevMode)
	deliveries.Interval = deliveryInterval
	deliveries.Outgoing = cfg.Outgoing
	issuers := newIssuers(cfg.ACME, st)
	issuers.outgoing = cfg.Outgoing
	vaultCAs := vaultpki.New(clk.Now, deliveries.DestinationChanged, cfg.DevMode)
	vaultCAs.Outgoing = cfg.Outgoing
	issuers.signers[domain.IssuerVaultPKI] = vaultCAs.Signer
	cas := newCA(cfg, st)
	issuers.signers[domain.IssuerBuiltin] = cas.Signer
	acmeSvc := &acmesvc.Service{
		Store: st, Issuer: instrument.Issuers(issuers.build), Signer: issuers.signer, Stored: deliveries.VersionStored, Audit: alog, Clock: clk,
		StaleAfter: policy.StaleAfter,
	}
	handlers := acmeSvc.JobHandlers(policy.DefaultLead)
	maps.Copy(handlers, deliveries.JobHandlers())
	maps.Copy(handlers, (&revocation.Service{CA: cas, Signer: issuers.signer, Store: st, Audit: alog}).JobHandlers())
	worker := jobs.NewWorker(st, handlers)
	worker.Held = deliveries.Held
	acmeSvc.Wake, deliveries.Wake = worker.Wake, worker.Wake
	advisor := &renewal.Advisor{
		Repo: st, Store: st, CA: &acme.Issuer{UserAgent: cfg.ACME.UserAgent, Outgoing: cfg.Outgoing}, Interval: cfg.ACME.RenewalPollInterval, Clock: clk,
	}
	acmeSvc.Advise = advisor.Wake
	h = NewHandler(cfg, st, alog, acmeSvc, deliveries, policy)
	start = func(ctx context.Context) func() {
		var wg sync.WaitGroup
		wg.Go(func() { worker.Run(ctx) })
		wg.Go(func() { deliveries.Run(ctx) })
		wg.Go(func() { cas.Run(ctx) })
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
		stopMetrics := metrics.Observe(st, policy)
		return func() { wg.Wait(); stopMetrics() }
	}
	return h, start, func() { acmeSvc.Interrupt(); alog.Flush() }
}
