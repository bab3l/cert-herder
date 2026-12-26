package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

var _ port.JobRepository = (*Store)(nil)

func (s *Store) sqlite() bool { return s.dialect == dialectSQLite }

func jobFromRow(r sqlitec.Job) (domain.Job, error) {
	id, err := uuid.Parse(r.ID)
	if err != nil {
		return domain.Job{}, fmt.Errorf("job id: %w", err)
	}
	subject, err := uuid.Parse(r.SubjectID)
	if err != nil {
		return domain.Job{}, fmt.Errorf("job subject: %w", err)
	}
	j := domain.Job{
		ID: id, Kind: domain.JobKind(r.Kind), SubjectID: subject, State: domain.JobState(r.State),
		Attempts: int(r.Attempts), MaxAttempts: int(r.MaxAttempts), RunAt: time.UnixMilli(r.RunAt).UTC(),
		LockedBy: r.LockedBy, LastError: r.LastError, RequestedBy: r.RequestedBy, TraceParent: r.TraceParent, Baseline: r.Baseline,
		CreatedAt: time.UnixMilli(r.CreatedAt).UTC(), UpdatedAt: time.UnixMilli(r.UpdatedAt).UTC(),
	}
	if r.FinishedAt > 0 {
		t := time.UnixMilli(r.FinishedAt).UTC()
		j.FinishedAt = &t
	}
	return j, nil
}

// jobOrNil converts a single-row result; a missing row is nil without an error.
func jobOrNil(r sqlitec.Job, err error) (*domain.Job, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	j, err := jobFromRow(r)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *Store) EnqueueJobIfNone(ctx context.Context, j *domain.Job) (bool, error) {
	now := time.Now().UTC()
	id := uuid.New()
	p := sqlitec.InsertJobParams{
		ID: id.String(), TenantID: defaultTenant, Kind: string(j.Kind), SubjectID: j.SubjectID.String(),
		MaxAttempts: int64(j.MaxAttempts), RunAt: j.RunAt.UnixMilli(), RequestedBy: j.RequestedBy,
		TraceParent: j.TraceParent, Baseline: j.Baseline, CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
	}
	var n int64
	var err error
	if s.sqlite() {
		n, err = s.qs.InsertJob(ctx, p)
	} else {
		n, err = s.qp.InsertJob(ctx, pgc.InsertJobParams(p))
	}
	if err != nil || n == 0 {
		return false, err
	}
	j.ID, j.State, j.CreatedAt, j.UpdatedAt = id, domain.JobQueued, now, now
	return true, nil
}

func (s *Store) EnqueueJob(ctx context.Context, j *domain.Job) error {
	// The existing job can finish between the statements, so go round again if it has gone.
	for range 5 {
		if ok, err := s.EnqueueJobIfNone(ctx, j); err != nil || ok {
			return err
		}
		p := sqlitec.ReplaceQueuedJobParams{
			Kind: string(j.Kind), RunAt: j.RunAt.UnixMilli(), MaxAttempts: int64(j.MaxAttempts),
			RequestedBy: j.RequestedBy, TraceParent: j.TraceParent, Baseline: j.Baseline, UpdatedAt: time.Now().UnixMilli(),
			TenantID: defaultTenant, SubjectID: j.SubjectID.String(),
		}
		var n int64
		var err error
		if s.sqlite() {
			n, err = s.qs.ReplaceQueuedJob(ctx, p)
		} else {
			n, err = s.qp.ReplaceQueuedJob(ctx, pgc.ReplaceQueuedJobParams(p))
		}
		if err != nil {
			return err
		}
		active, err := s.activeJob(ctx, j.SubjectID)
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

func (s *Store) activeJob(ctx context.Context, subject uuid.UUID) (*domain.Job, error) {
	p := sqlitec.GetActiveJobParams{TenantID: defaultTenant, SubjectID: subject.String()}
	if s.sqlite() {
		return jobOrNil(s.qs.GetActiveJob(ctx, p))
	}
	r, err := s.qp.GetActiveJob(ctx, pgc.GetActiveJobParams(p))
	return jobOrNil(sqlitec.Job(r), err)
}

func (s *Store) GetJob(ctx context.Context, id uuid.UUID) (*domain.Job, error) {
	p := sqlitec.GetJobParams{TenantID: defaultTenant, ID: id.String()}
	if s.sqlite() {
		return jobOrNil(s.qs.GetJob(ctx, p))
	}
	r, err := s.qp.GetJob(ctx, pgc.GetJobParams(p))
	return jobOrNil(sqlitec.Job(r), err)
}

func (s *Store) ListJobs(ctx context.Context, subjectID uuid.UUID) ([]domain.Job, error) {
	p := sqlitec.ListJobsForSubjectParams{TenantID: defaultTenant, SubjectID: subjectID.String()}
	var rows []sqlitec.Job
	if s.sqlite() {
		var err error
		if rows, err = s.qs.ListJobsForSubject(ctx, p); err != nil {
			return nil, err
		}
	} else {
		pg, err := s.qp.ListJobsForSubject(ctx, pgc.ListJobsForSubjectParams(p))
		if err != nil {
			return nil, err
		}
		for _, r := range pg {
			rows = append(rows, sqlitec.Job(r))
		}
	}
	out := make([]domain.Job, 0, len(rows))
	for _, r := range rows {
		j, err := jobFromRow(r)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

func (s *Store) ClaimJob(ctx context.Context, lockedBy string, now, until time.Time) (*domain.Job, error) {
	next := sqlitec.NextRunnableJobIDParams{RunAt: now.UnixMilli(), LockedUntil: now.UnixMilli()}
	// Another worker may take the job between the statements; then try the next one.
	for range 5 {
		var id string
		var err error
		if s.sqlite() {
			id, err = s.qs.NextRunnableJobID(ctx, next)
		} else {
			id, err = s.qp.NextRunnableJobID(ctx, pgc.NextRunnableJobIDParams(next))
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		p := sqlitec.ClaimJobParams{LockedBy: lockedBy, LockedUntil: until.UnixMilli(), Now: now.UnixMilli(), ID: id}
		var n int64
		if s.sqlite() {
			n, err = s.qs.ClaimJob(ctx, p)
		} else {
			n, err = s.qp.ClaimJob(ctx, pgc.ClaimJobParams(p))
		}
		if err != nil {
			return nil, err
		}
		if n > 0 {
			jid, err := uuid.Parse(id)
			if err != nil {
				return nil, err
			}
			return s.GetJob(ctx, jid)
		}
	}
	return nil, nil
}

func (s *Store) ExtendJob(ctx context.Context, j *domain.Job, until time.Time) (bool, error) {
	p := sqlitec.ExtendJobParams{LockedUntil: until.UnixMilli(), ID: j.ID.String(), LockedBy: j.LockedBy}
	var n int64
	var err error
	if s.sqlite() {
		n, err = s.qs.ExtendJob(ctx, p)
	} else {
		n, err = s.qp.ExtendJob(ctx, pgc.ExtendJobParams(p))
	}
	return n > 0, err
}

func (s *Store) ReleaseJob(ctx context.Context, j *domain.Job) (bool, error) {
	p := sqlitec.ReleaseJobParams{
		State: string(j.State), Attempts: int64(j.Attempts), RunAt: j.RunAt.UnixMilli(), LastError: j.LastError,
		UpdatedAt: time.Now().UnixMilli(), ID: j.ID.String(), LockedBy: j.LockedBy,
	}
	if j.FinishedAt != nil {
		p.FinishedAt = j.FinishedAt.UnixMilli()
	}
	var n int64
	var err error
	if s.sqlite() {
		n, err = s.qs.ReleaseJob(ctx, p)
	} else {
		n, err = s.qp.ReleaseJob(ctx, pgc.ReleaseJobParams(p))
	}
	return n > 0, err
}

func (s *Store) DeleteFinishedJobs(ctx context.Context, before time.Time) (int64, error) {
	if s.sqlite() {
		return s.qs.DeleteFinishedJobs(ctx, before.UnixMilli())
	}
	return s.qp.DeleteFinishedJobs(ctx, before.UnixMilli())
}

func (s *Store) CountJobs(ctx context.Context) ([]domain.JobCount, error) {
	var rows []sqlitec.CountJobsRow
	if s.sqlite() {
		var err error
		if rows, err = s.qs.CountJobs(ctx); err != nil {
			return nil, err
		}
	} else {
		pg, err := s.qp.CountJobs(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range pg {
			rows = append(rows, sqlitec.CountJobsRow(r))
		}
	}
	out := make([]domain.JobCount, 0, len(rows))
	for _, r := range rows {
		out = append(out, domain.JobCount{Kind: domain.JobKind(r.Kind), State: domain.JobState(r.State), Total: r.Total})
	}
	return out, nil
}
