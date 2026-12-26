package domain

import (
	"time"

	"github.com/google/uuid"
)

// JobKind says what a job does. The subject is a certificate for every kind so far.
type JobKind string

const (
	JobCertIssue JobKind = "cert.issue"
	JobCertRenew JobKind = "cert.renew"
	// JobCertRenewDue is queued by the scheduler, and does nothing if renewal is no longer due.
	JobCertRenewDue JobKind = "cert.renew_due"
)

// JobState is the lifecycle state of a job. A job waiting to be retried is queued.
type JobState string

const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
)

// Job is a unit of background work that survives restarts.
type Job struct {
	ID          uuid.UUID
	TenantID    TenantID // set by the store
	Kind        JobKind
	SubjectID   uuid.UUID
	State       JobState
	Attempts    int
	MaxAttempts int
	RunAt       time.Time
	LockedBy    string
	LastError   string
	RequestedBy string
	TraceParent string // W3C trace context of the request that queued the job
	// Baseline is the ID of the newest certificate when the job was requested, or "". A newer one
	// means the job is already done, even if its result was never stored.
	Baseline   string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	FinishedAt *time.Time
}

// JobCount is the number of stored jobs of one kind and state.
type JobCount struct {
	Kind  JobKind
	State JobState
	Total int64
}
