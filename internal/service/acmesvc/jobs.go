package acmesvc

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/port"
)

const (
	// maxAttempts for requested work spans about five days of backoff.
	maxAttempts = 12
	// The least and greatest wait when another worker holds the certificate's lock.
	minBusyDelay = 5 * time.Second
	busyDelay    = 5 * time.Minute
)

var (
	// ErrNotFound means there is no such certificate.
	ErrNotFound = errors.New("certificate not found")
	// ErrNotACME means the certificate is managed by hand.
	ErrNotACME = errors.New("the certificate is requested from the CA by hand, not issued automatically")

	errInterrupted = errors.New("earlier attempts were interrupted; waiting before the next order")
)

// CheckPolicy reports whether the certificate's consumer, profile and issuer permit it as they are now. If
// not, the error is a [domain.InvalidError].
func CheckPolicy(ctx context.Context, store port.InventoryRepository, cert *domain.Certificate) error {
	_, _, err := permitted(ctx, store, cert)
	return err
}

// permitted is CheckPolicy, and returns the profile and issuer, which are nil if the certificate has none.
func permitted(ctx context.Context, store port.InventoryRepository, cert *domain.Certificate) (*domain.Profile, *domain.Issuer, error) {
	consumer, err := referred(ctx, cert.ConsumerID, store.GetConsumer)
	if err != nil {
		return nil, nil, err
	}
	profile, err := referred(ctx, cert.ProfileID, store.GetProfile)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := referred(ctx, cert.IssuerID, store.GetIssuer)
	if err != nil {
		return nil, nil, err
	}
	if err := domain.CheckPolicy(cert, consumer, profile); err != nil {
		return nil, nil, err
	}
	return profile, issuer, domain.CheckIssuer(cert, profile, issuer)
}

// referred gets what an optional ID refers to.
func referred[T any](ctx context.Context, id *uuid.UUID, get func(context.Context, uuid.UUID) (*T, error)) (*T, error) {
	if id == nil {
		return nil, nil
	}
	v, err := get(ctx, *id)
	if err == nil && v == nil {
		err = port.ErrBadReference
	}
	return v, err
}

// Enqueue queues an issue or renewal requested by the caller. If one is already waiting, such as
// for a retry, it runs now instead. It returns [ErrInProgress] if one has started. Issuing ends the status revoked.
func (s *Service) Enqueue(ctx context.Context, tenant domain.TenantID, id uuid.UUID, kind domain.JobKind) (*domain.Job, error) {
	return s.EnqueueAs(ctx, tenant, id, kind, uuid.Nil)
}

// EnqueueAs is Enqueue with the ID for the job, should it be a new one.
func (s *Service) EnqueueAs(ctx context.Context, tenant domain.TenantID, id uuid.UUID, kind domain.JobKind, jobID uuid.UUID) (*domain.Job, error) {
	return s.enqueue(ctx, tenant, id, kind, s.now(), kind == domain.JobCertIssue, func(q port.JobQueue, j *domain.Job) error {
		j.ID = jobID
		if kind == domain.JobCertIssue {
			return q.EnqueueJobReopening(ctx, j)
		}
		return q.EnqueueJob(ctx, j)
	})
}

// Replace queues a renewal of a certificate that was just revoked, to have another one instead.
func (s *Service) Replace(ctx context.Context, tenant domain.TenantID, id uuid.UUID) (*domain.Job, error) {
	return s.enqueue(ctx, tenant, id, domain.JobCertRenew, s.now(), true, func(q port.JobQueue, j *domain.Job) error { return q.EnqueueJobReopening(ctx, j) })
}

// RenewLater queues a renewal for a later time, unless the certificate has an unfinished job.
func (s *Service) RenewLater(ctx context.Context, tenant domain.TenantID, id uuid.UUID, at time.Time) error {
	_, err := s.enqueue(ctx, tenant, id, domain.JobCertRenew, at, false, func(q port.JobQueue, j *domain.Job) error {
		_, err := q.EnqueueJobIfNone(ctx, j)
		return err
	})
	return err
}

func (s *Service) enqueue(ctx context.Context, tenant domain.TenantID, id uuid.UUID, kind domain.JobKind, at time.Time, reopen bool, store func(port.JobQueue, *domain.Job) error) (*domain.Job, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("acme service not configured")
	}
	repo := s.Store.Tenant(tenant)
	cert, err := repo.GetCertificate(ctx, id)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, ErrNotFound
	}
	if !cert.ProviderKind.Automatic() {
		return nil, ErrNotACME
	}
	latest, err := repo.GetLatestVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	if kind == domain.JobCertRenew && latest != nil && latest.NeedsCSR() {
		return nil, errNeedsCSR
	}
	if cert.Status == domain.StatusRevoked && !reopen {
		return nil, errRevoked
	}
	j := &domain.Job{
		Kind: kind, SubjectID: id, MaxAttempts: maxAttempts, RunAt: at,
		RequestedBy: auth.Actor(ctx), TraceParent: jobs.TraceParent(ctx),
		Baseline: versionID(latest),
	}
	if err := store(repo, j); err != nil {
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

func versionID(iss *domain.CertificateVersion) string {
	if iss == nil {
		return ""
	}
	return iss.ID.String()
}

// JobHandlers returns the job kinds this service runs. defaultLead is how long before expiry to
// renew when a certificate does not say.
func (s *Service) JobHandlers(defaultLead time.Duration) map[domain.JobKind]jobs.Handler {
	return map[domain.JobKind]jobs.Handler{
		domain.JobCertIssue: func(ctx context.Context, j *domain.Job) error {
			return s.obtainOnce(ctx, j, false)
		},
		domain.JobCertRenew: func(ctx context.Context, j *domain.Job) error {
			return s.obtainOnce(ctx, j, true)
		},
		// Not retried here: the scheduler queues a new job when the certificate's backoff has passed.
		domain.JobCertRenewDue: func(ctx context.Context, j *domain.Job) error {
			err := s.RenewACMEIfDue(ctx, j.TenantID, j.SubjectID, defaultLead)
			if err == nil || errors.Is(err, ErrInProgress) || errors.Is(err, port.ErrLockLost) {
				return s.jobError(ctx, j, err)
			}
			return jobs.Permanent(err)
		},
	}
}

// obtainOnce makes a job safe to run again: a certificate newer than the job's baseline means an
// earlier run succeeded, but its worker died or lost the job before saying so. If it died before, the next run
// respects the time that was set for that case.
func (s *Service) obtainOnce(ctx context.Context, j *domain.Job, renew bool) error {
	var wait *time.Time
	err := s.runObtain(ctx, j.TenantID, j.SubjectID, renew, func(cert *domain.Certificate, latest *domain.CertificateVersion) (decision, error) {
		if versionID(latest) != j.Baseline {
			return alreadyDone, nil
		}
		// The database keeps milliseconds of a job's time, so it can start a little early.
		if next := cert.RenewalNextAttemptAt; j.Attempts > 1 && next != nil && next.After(s.now().Add(time.Second)) {
			wait = next
			return notDue, nil
		}
		return proceed, nil
	})
	if err == nil && wait != nil {
		return jobs.Postpone(errInterrupted, *wait)
	}
	return s.jobError(ctx, j, err)
}

func (s *Service) jobError(ctx context.Context, j *domain.Job, err error) error {
	var invalid domain.InvalidError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInProgress):
		return jobs.Postpone(err, s.whenFree(ctx, j))
	case errors.Is(err, port.ErrLockLost):
		return jobs.RetryAt(err, s.whenFree(ctx, j))
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrNotACME), errors.As(err, &invalid):
		return jobs.Permanent(err)
	}
	// Follow the certificate's own backoff, which allows for the current version's expiry.
	// A time in the past belongs to an earlier failure, so the default backoff applies.
	if cert, rerr := s.Store.Tenant(j.TenantID).GetCertificate(ctx, j.SubjectID); rerr == nil && cert != nil &&
		cert.RenewalNextAttemptAt != nil && cert.RenewalNextAttemptAt.After(s.now()) {
		return jobs.RetryAt(err, *cert.RenewalNextAttemptAt)
	}
	return err
}

// whenFree returns when to look again for the certificate's lock: once it ends if its holder has died.
func (s *Service) whenFree(ctx context.Context, j *domain.Job) time.Time {
	now := s.now()
	wait := busyDelay
	if cert, err := s.Store.Tenant(j.TenantID).GetCertificate(ctx, j.SubjectID); err == nil && cert != nil {
		wait = 0
		if cert.RenewalStartedAt != nil {
			wait = cert.RenewalStartedAt.Add(s.staleAfter() + time.Second).Sub(now)
		}
	}
	return now.Add(min(max(wait, minBusyDelay), busyDelay))
}
