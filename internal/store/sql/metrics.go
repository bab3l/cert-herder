package sqlstore

import (
	"context"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

// CountByExpiry leaves out ranges without certificates, and revoked certificates.
func (s *Store) CountByExpiry(ctx context.Context, now time.Time) ([]domain.ExpiryCount, error) {
	in := func(days int) string { return formatTime(now.Add(time.Duration(days) * 24 * time.Hour)) }
	rows, err := s.q.CountByExpiry(ctx, sqlcgen.CountByExpiryParams{
		Now: in(0), In1d: in(1), In7d: in(7), In14d: in(14), In30d: in(30), In90d: in(90),
	})
	return convert(rows, err, func(r sqlcgen.CountByExpiryRow) (domain.ExpiryCount, error) {
		var p reader
		return domain.ExpiryCount{In: r.ExpiresIn, Automatic: r.Automatic == 1, First: p.time(r.FirstNotAfter), Total: r.Total}, p.err
	})
}

// CountDueJobs leaves out kinds without due jobs.
func (s *Store) CountDueJobs(ctx context.Context, now time.Time) ([]domain.DueJobs, error) {
	rows, err := s.q.CountDueJobs(ctx, now.UnixMilli())
	return convert(rows, err, func(r sqlcgen.CountDueJobsRow) (domain.DueJobs, error) {
		return domain.DueJobs{Kind: domain.JobKind(r.Kind), Since: fromMillis(r.DueSince), Total: r.Total}, nil
	})
}
