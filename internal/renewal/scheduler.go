package renewal

import (
	"context"
	"log/slog"
	"time"

	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// jobRetention is how long finished jobs stay visible. The audit log is kept separately.
const jobRetention = 30 * 24 * time.Hour

// Scheduler periodically queues a job for each ACME certificate, of any tenant, in its renewal window.
type Scheduler struct {
	Repo   port.SystemRepository
	Store  port.Stores
	Jobs   port.JobRunner
	Wake   func() // optional
	Cfg    config.ACMEConfig
	Policy Policy
	Clock  clock.Clock
	Logger *slog.Logger
}

// Run blocks until ctx is cancelled, polling the store for renewal candidates.
func (s *Scheduler) Run(ctx context.Context) {
	if s == nil || s.Repo == nil || s.Store == nil || s.Jobs == nil {
		return
	}
	lg := s.Logger
	if lg == nil {
		lg = slog.Default()
	}
	clk := s.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	t := time.NewTicker(s.Cfg.RenewalPollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tick(ctx, lg, clk)
		}
	}
}

func (s *Scheduler) tick(ctx context.Context, lg *slog.Logger, clk clock.Clock) {
	rows, err := s.Repo.ListRenewalCandidates(ctx)
	if err != nil {
		lg.Error("renewal scan", "error", err)
		return
	}
	now := clk.Now().UTC()
	staleBefore := s.Policy.StaleBefore(now)
	lead := s.Policy.DefaultLead
	for _, row := range rows {
		if !domain.ShouldRenewACME(row, now, lead, staleBefore) {
			continue
		}
		queued, err := s.Store.Tenant(row.TenantID).EnqueueJobIfNone(ctx, &domain.Job{
			Kind: domain.JobCertRenewDue, SubjectID: row.CertificateID, MaxAttempts: 1, RunAt: now,
			RequestedBy: domain.ActorRenewalScheduler,
		})
		if err != nil {
			lg.Error("queue renewal", "tenant_id", row.TenantID, "certificate_id", row.CertificateID, "error", err)
		} else if queued && s.Wake != nil {
			s.Wake()
		}
	}
	if _, err := s.Jobs.DeleteFinishedJobs(ctx, now.Add(-jobRetention)); err != nil {
		lg.Error("delete old jobs", "error", err)
	}
}
