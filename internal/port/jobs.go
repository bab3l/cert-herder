package port

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// ErrJobRunning means the subject's job has already started, so a new one was not queued.
var ErrJobRunning = errors.New("already in progress")

// JobQueue is one tenant's background jobs. A subject and target have at most one unfinished job.
type JobQueue interface {
	// EnqueueJob stores j and fills in its ID, tenant, state and times. If a job for them is
	// already waiting, that one takes over j's settings and is returned in j. It returns
	// [ErrJobRunning] if one has started.
	EnqueueJob(ctx context.Context, j *domain.Job) error
	// EnqueueJobReopening is EnqueueJob for the job of a certificate, and in the same step ends its status revoked.
	EnqueueJobReopening(ctx context.Context, j *domain.Job) error
	// EnqueueJobIfNone stores j unless its subject and target have an unfinished job.
	EnqueueJobIfNone(ctx context.Context, j *domain.Job) (bool, error)
	GetJob(ctx context.Context, id uuid.UUID) (*domain.Job, error)
	// ListJobs returns the 50 newest jobs of a subject for every target.
	ListJobs(ctx context.Context, subjectID uuid.UUID) ([]domain.Job, error)
	ListAllJobs(ctx context.Context, subjectID uuid.UUID) ([]domain.Job, error)
}

// JobClaim says which job a worker wants, and until when it locks it.
type JobClaim struct {
	// Delivery asks for a delivery, and otherwise for any other kind. See [domain.JobKind.IsDelivery].
	Delivery bool
	// Skip, if set, reports whether to leave out a tenant's jobs.
	Skip func(domain.TenantID) bool
	// Held destinations get no deliveries.
	Held       []HeldDestination
	LockedBy   string
	Now, Until time.Time
}

// HeldDestination has to wait unless its settings have changed since this revision.
type HeldDestination struct {
	ID       uuid.UUID
	Revision int64
}

// JobRunner is what the worker needs. It covers all tenants; each job names its own.
type JobRunner interface {
	// ClaimJob locks the next runnable job, or returns nil. Tenants take turns: the one with the fewest
	// running jobs of the same sort comes first. Deliveries to a destination whose login was refused are left
	// out until its [domain.JobDestinationLogin] has ended. A job whose lock has expired is runnable, because its
	// worker must have died.
	ClaimJob(ctx context.Context, c JobClaim) (*domain.Job, error)
	// ExtendJob and ReleaseJob return false if the job is no longer locked by j.LockedBy.
	ExtendJob(ctx context.Context, j *domain.Job, until time.Time) (bool, error)
	// ReleaseJob unlocks the job and stores its state, attempts, run time and error.
	ReleaseJob(ctx context.Context, j *domain.Job) (bool, error)
	DeleteFinishedJobs(ctx context.Context, before time.Time) (int64, error)
	CountJobs(ctx context.Context) ([]domain.JobCount, error)
}
