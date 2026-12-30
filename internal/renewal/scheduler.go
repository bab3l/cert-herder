package renewal

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/config"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/service/acmesvc"
)

// jobRetention is how long finished jobs stay visible. The audit log is kept separately.
const jobRetention = 30 * 24 * time.Hour

// tickTimeout ends a search for work that hangs, as when the network to the database fails silently.
const tickTimeout = 5 * time.Minute

// Scheduler periodically queues a job for each automatically issued certificate, of any tenant, in its renewal window.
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

// blocked reports whether policy still forbids a certificate that has failed. The failure is already
// visible, and trying again cannot succeed until someone changes the certificate or the policy.
func (s *Scheduler) blocked(ctx context.Context, lg *slog.Logger, row domain.RenewalCandidate) bool {
	store := s.Store.Tenant(row.TenantID)
	cert, err := store.GetCertificate(ctx, row.CertificateID)
	if err == nil && cert != nil {
		err = acmesvc.CheckPolicy(ctx, store, cert)
	}
	var invalid domain.InvalidError
	if err != nil && !errors.As(err, &invalid) {
		lg.Error("check policy before renewal", "tenant_id", row.TenantID, "certificate_id", row.CertificateID, "error", err)
	}
	return err != nil || cert == nil
}

func (s *Scheduler) tick(ctx context.Context, lg *slog.Logger, clk clock.Clock) {
	ctx, cancel := context.WithTimeout(ctx, tickTimeout)
	defer cancel()
	now := clk.Now().UTC()
	staleBefore := s.Policy.StaleBefore(now)
	if n, err := s.Repo.RepairAbandonedRenewals(ctx, staleBefore); err != nil {
		lg.Error("repair interrupted renewals", "error", err)
	} else if n > 0 {
		lg.Warn("released certificates whose issuing was interrupted", "count", n)
	}
	rows, err := s.Repo.ListRenewalCandidates(ctx)
	if err != nil {
		lg.Error("renewal scan", "error", err)
		return
	}
	lead := s.Policy.DefaultLead
	for _, row := range rows {
		if !domain.ShouldRenewACME(row, now, lead, staleBefore) {
			continue
		}
		if row.Status == domain.StatusFailed && s.blocked(ctx, lg, row) {
			continue
		}
		queued, err := s.Store.Tenant(row.TenantID).EnqueueJobIfNone(ctx, &domain.Job{
			Kind: domain.JobCertRenewDue, SubjectID: row.CertificateID, MaxAttempts: 2, RunAt: now, // the second is for work that was interrupted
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
	if _, err := s.Repo.DeleteExpiredRequests(ctx, now); err != nil {
		lg.Error("delete old idempotency keys", "error", err)
	}
}
