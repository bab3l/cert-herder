package acmesvc

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	// maxAttempts for requested work spans about five days of backoff.
	maxAttempts = 12
	// busyDelay is the wait when another worker holds the request's lock.
	busyDelay = 5 * time.Minute
)

var (
	// ErrNotFound means there is no such certificate request.
	ErrNotFound = errors.New("cert request not found")
	// ErrNotACME means the request is managed by hand.
	ErrNotACME = errors.New("not an ACME request")
)

// Enqueue queues an issue or renewal requested by the caller. If one is already waiting, such as
// for a retry, it runs now instead. It returns [ErrInProgress] if one has started.
func (s *Service) Enqueue(ctx context.Context, id uuid.UUID, kind domain.JobKind) (*domain.Job, error) {
	if s == nil || s.Repo == nil || s.Jobs == nil {
		return nil, errors.New("acme service not configured")
	}
	req, err := s.Repo.GetCertRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNotFound
	}
	if req.ProviderKind != domain.ProviderKindACME {
		return nil, ErrNotACME
	}
	latest, err := s.Repo.GetLatestIssuance(ctx, id)
	if err != nil {
		return nil, err
	}
	j := &domain.Job{
		Kind: kind, SubjectID: id, MaxAttempts: maxAttempts, RunAt: s.now(),
		RequestedBy: auth.Actor(ctx), TraceParent: jobs.TraceParent(ctx),
		Baseline: issuanceID(latest),
	}
	if err := s.Jobs.EnqueueJob(ctx, j); err != nil {
		if errors.Is(err, port.ErrJobRunning) {
			return nil, ErrInProgress
		}
		return nil, err
	}
	if s.Wake != nil {
		s.Wake()
	}
	return j, nil
}

func issuanceID(iss *domain.CertificateIssuance) string {
	if iss == nil {
		return ""
	}
	return iss.ID.String()
}

// JobHandlers returns the job kinds this service runs. defaultLead is how long before expiry to
// renew when a request does not say.
func (s *Service) JobHandlers(defaultLead time.Duration) map[domain.JobKind]jobs.Handler {
	return map[domain.JobKind]jobs.Handler{
		domain.JobCertIssue: func(ctx context.Context, j *domain.Job) error {
			return s.obtainOnce(ctx, j, false)
		},
		domain.JobCertRenew: func(ctx context.Context, j *domain.Job) error {
			return s.obtainOnce(ctx, j, true)
		},
		// Not retried here: the scheduler queues a new job when the request's backoff has passed.
		domain.JobCertRenewDue: func(ctx context.Context, j *domain.Job) error {
			return s.RenewACMEIfDue(ctx, j.SubjectID, defaultLead)
		},
	}
}

// obtainOnce makes a job safe to run again: a certificate newer than the job's baseline means an
// earlier run succeeded, but its worker died or lost the job before saying so.
func (s *Service) obtainOnce(ctx context.Context, j *domain.Job, renew bool) error {
	err := s.runObtain(ctx, j.SubjectID, renew, func(_ *domain.CertRequest, latest *domain.CertificateIssuance) decision {
		if issuanceID(latest) != j.Baseline {
			return alreadyDone
		}
		return proceed
	})
	return s.jobError(ctx, j, err)
}

func (s *Service) jobError(ctx context.Context, j *domain.Job, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInProgress):
		return jobs.Postpone(err, s.now().Add(busyDelay))
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrNotACME):
		return jobs.Permanent(err)
	}
	// Follow the request's own backoff, which allows for the current certificate's expiry.
	// A time in the past belongs to an earlier failure, so the default backoff applies.
	if req, rerr := s.Repo.GetCertRequest(ctx, j.SubjectID); rerr == nil && req != nil &&
		req.RenewalNextAttemptAt != nil && req.RenewalNextAttemptAt.After(s.now()) {
		return jobs.RetryAt(err, *req.RenewalNextAttemptAt)
	}
	return err
}
