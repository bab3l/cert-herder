package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

func jobFromRow(r sqlcgen.Job) (domain.Job, error) {
	var p reader
	j := domain.Job{
		ID: p.id(r.ID), TenantID: domain.TenantID(r.TenantID), Kind: domain.JobKind(r.Kind), SubjectID: p.id(r.SubjectID), TargetID: p.optionalID(r.TargetID),
		State: domain.JobState(r.State), Attempts: int(r.Attempts), MaxAttempts: int(r.MaxAttempts), RunAt: fromMillis(r.RunAt),
		LockedBy: r.LockedBy, LastError: r.LastError, RequestedBy: r.RequestedBy, TraceParent: r.TraceParent, Baseline: r.Baseline,
		CreatedAt: fromMillis(r.CreatedAt), UpdatedAt: fromMillis(r.UpdatedAt),
	}
	if r.FinishedAt > 0 {
		t := fromMillis(r.FinishedAt)
		j.FinishedAt = &t
	}
	return j, p.err
}

func (t *tenantStore) EnqueueJobIfNone(ctx context.Context, j *domain.Job) (bool, error) {
	return t.enqueueIfNone(ctx, t.q, j)
}

func (t *tenantStore) enqueueIfNone(ctx context.Context, q *sqlcgen.Queries, j *domain.Job) (bool, error) {
	now := time.Now().UTC()
	n, err := q.InsertJob(ctx, sqlcgen.InsertJobParams{
		ID: newID(&j.ID), TenantID: t.tenant, Kind: string(j.Kind), SubjectID: j.SubjectID.String(), TargetID: optionalID(j.TargetID),
		MaxAttempts: int64(j.MaxAttempts), RunAt: j.RunAt.UnixMilli(), RequestedBy: j.RequestedBy,
		TraceParent: j.TraceParent, Baseline: j.Baseline, CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
	})
	if err != nil || n == 0 {
		return false, err
	}
	j.TenantID, j.State, j.CreatedAt, j.UpdatedAt = t.id, domain.JobQueued, now, now
	return true, nil
}

func (t *tenantStore) EnqueueJob(ctx context.Context, j *domain.Job) error {
	return t.enqueue(ctx, t.q, j)
}

func (t *tenantStore) EnqueueJobReopening(ctx context.Context, j *domain.Job) error {
	return t.inTx(ctx, func(q *sqlcgen.Queries) error {
		if err := q.ReopenCertificate(ctx, sqlcgen.ReopenCertificateParams{UpdatedAt: formatTime(time.Now()), TenantID: t.tenant, ID: j.SubjectID.String()}); err != nil {
			return err
		}
		return t.enqueue(ctx, q, j)
	})
}

func (t *tenantStore) enqueue(ctx context.Context, q *sqlcgen.Queries, j *domain.Job) error {
	// The existing job can finish between the statements, so go round again if it has gone.
	for range 5 {
		if ok, err := t.enqueueIfNone(ctx, q, j); err != nil || ok {
			return err
		}
		n, err := q.ReplaceQueuedJob(ctx, sqlcgen.ReplaceQueuedJobParams{
			Kind: string(j.Kind), RunAt: j.RunAt.UnixMilli(), MaxAttempts: int64(j.MaxAttempts),
			RequestedBy: j.RequestedBy, TraceParent: j.TraceParent, Baseline: j.Baseline, UpdatedAt: time.Now().UnixMilli(),
			TenantID: t.tenant, SubjectID: j.SubjectID.String(), TargetID: optionalID(j.TargetID),
		})
		if err != nil {
			return err
		}
		row, err := q.GetActiveJob(ctx, sqlcgen.GetActiveJobParams{TenantID: t.tenant, SubjectID: j.SubjectID.String(), TargetID: optionalID(j.TargetID)})
		active, err := one(row, err, jobFromRow)
		if err != nil {
			return err
		}
		switch {
		case active == nil:
		case n > 0:
			*j = *active
			return nil
		case active.State == domain.JobRunning:
			return port.ErrJobRunning
		}
	}
	return errors.New("queue job: the subject's jobs keep changing")
}

func (t *tenantStore) GetJob(ctx context.Context, id uuid.UUID) (*domain.Job, error) {
	row, err := t.q.GetJob(ctx, sqlcgen.GetJobParams{TenantID: t.tenant, ID: id.String()})
	return one(row, err, jobFromRow)
}

func (t *tenantStore) ListJobs(ctx context.Context, subjectID uuid.UUID) ([]domain.Job, error) {
	return t.listJobs(ctx, subjectID, 50)
}

func (t *tenantStore) ListAllJobs(ctx context.Context, subjectID uuid.UUID) ([]domain.Job, error) {
	return t.listJobs(ctx, subjectID, math.MaxInt32)
}

func (t *tenantStore) listJobs(ctx context.Context, subjectID uuid.UUID, limit int64) ([]domain.Job, error) {
	rows, err := t.q.ListJobsForSubject(ctx, sqlcgen.ListJobsForSubjectParams{TenantID: t.tenant, SubjectID: subjectID.String(), MaxRows: limit})
	return convert(rows, err, jobFromRow)
}

func (s *Store) ClaimJob(ctx context.Context, c port.JobClaim) (*domain.Job, error) {
	next := sqlcgen.NextRunnableJobsParams{Now: c.Now.UnixMilli(), Sort: "other"}
	if c.Delivery {
		next.Sort = "delivery"
	}
	var held strings.Builder
	for _, d := range c.Held {
		fmt.Fprintf(&held, "%s:%d,", d.ID, d.Revision)
	}
	next.Held = held.String()
	// Other workers may take the jobs between the statements; then look again.
	for range 5 {
		rows, err := s.q.NextRunnableJobs(ctx, next)
		if err != nil {
			return nil, err
		}
		if c.Skip != nil {
			rows = slices.DeleteFunc(rows, func(r sqlcgen.NextRunnableJobsRow) bool { return c.Skip(domain.TenantID(r.TenantID)) })
		}
		if len(rows) == 0 {
			return nil, nil
		}
		for _, r := range rows {
			n, err := s.q.ClaimJob(ctx, sqlcgen.ClaimJobParams{LockedBy: c.LockedBy, LockedUntil: c.Until.UnixMilli(), Now: c.Now.UnixMilli(), ID: r.ID})
			if err != nil {
				return nil, err
			}
			if n > 0 {
				row, err := s.q.GetClaimedJob(ctx, sqlcgen.GetClaimedJobParams{ID: r.ID, LockedBy: c.LockedBy})
				return one(row, err, jobFromRow)
			}
		}
	}
	return nil, nil
}

func (s *Store) ExtendJob(ctx context.Context, j *domain.Job, until time.Time) (bool, error) {
	n, err := s.q.ExtendJob(ctx, sqlcgen.ExtendJobParams{LockedUntil: until.UnixMilli(), ID: j.ID.String(), LockedBy: j.LockedBy})
	return n > 0, err
}

func (s *Store) ReleaseJob(ctx context.Context, j *domain.Job) (bool, error) {
	p := sqlcgen.ReleaseJobParams{
		State: string(j.State), Attempts: int64(j.Attempts), RunAt: j.RunAt.UnixMilli(), LastError: j.LastError,
		UpdatedAt: time.Now().UnixMilli(), ID: j.ID.String(), LockedBy: j.LockedBy,
	}
	if j.FinishedAt != nil {
		p.FinishedAt = j.FinishedAt.UnixMilli()
	}
	n, err := s.q.ReleaseJob(ctx, p)
	return n > 0, err
}

func (s *Store) DeleteFinishedJobs(ctx context.Context, before time.Time) (int64, error) {
	return s.q.DeleteFinishedJobs(ctx, before.UnixMilli())
}

func (s *Store) CountJobs(ctx context.Context) ([]domain.JobCount, error) {
	rows, err := s.q.CountJobs(ctx)
	return convert(rows, err, func(r sqlcgen.CountJobsRow) (domain.JobCount, error) {
		return domain.JobCount{Kind: domain.JobKind(r.Kind), State: domain.JobState(r.State), Total: r.Total}, nil
	})
}
