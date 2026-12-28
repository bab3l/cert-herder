package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// JobKind says what a job does. The subject is a certificate, except for [JobDestinationLogin] and
// [JobCertRevoke], and the target the destination of a delivery.
type JobKind string

const (
	JobCertIssue JobKind = "cert.issue"
	JobCertRenew JobKind = "cert.renew"
	// JobCertRenewDue is queued by the scheduler, and does nothing if renewal is no longer due.
	JobCertRenewDue JobKind = "cert.renew_due"
	// JobCertRevoke tells the CA about a revocation until it confirms. Its subject is the version.
	JobCertRevoke JobKind = "cert.revoke"
	// JobDeliver brings one destination up to date with the certificate's current version.
	JobDeliver JobKind = "delivery.deliver"
	// JobDeliveryCheck looks whether a destination still holds what was delivered.
	JobDeliveryCheck JobKind = "delivery.check"
	// JobDestinationLogin waits until a destination accepts our login again. Its subject is the destination,
	// and its baseline the destination's revision. Deliveries there wait for it.
	JobDestinationLogin JobKind = "delivery.login"
	// JobLoginAttempt is never queued. It marks stored login attempts; see [LoginAttempt].
	JobLoginAttempt JobKind = "delivery.login_attempt"
)

// IsDelivery reports whether the job delivers certificates. Deliveries take seconds and issuing can take
// many minutes, so each has its own workers.
func (k JobKind) IsDelivery() bool { return strings.HasPrefix(string(k), "delivery.") }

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
	TargetID    *uuid.UUID // set only for deliveries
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
