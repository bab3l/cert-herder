package renewal

import (
	"context"
	"log/slog"
	"time"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Scheduler periodically renews ACME certificates that are in their renewal window.
type Scheduler struct {
	Repo    port.CertRequestRepository
	Renewer port.ACMERenewRunner
	Cfg     config.ACMEConfig
	Policy  Policy
	Clock   clock.Clock
	Logger  *slog.Logger
}

// Run blocks until ctx is cancelled, polling the store for renewal candidates.
func (s *Scheduler) Run(ctx context.Context) {
	if s == nil || s.Repo == nil || s.Renewer == nil {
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
	rows, err := s.Repo.ListACMERenewalScanRows(ctx)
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
		rctx := auth.WithActor(ctx, domain.ActorRenewalScheduler)
		if err := s.Renewer.RenewACMEIfDue(rctx, row.RequestID, lead); err != nil {
			lg.Warn("renewal failed", "request_id", row.RequestID, "error", err)
		}
	}
}
