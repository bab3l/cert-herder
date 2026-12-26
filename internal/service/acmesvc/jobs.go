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
	// busyDelay is the wait when another worker holds the certificate's lock.
	busyDelay = 5 * time.Minute
)

var (
	// ErrNotFound means there is no such certificate.
	ErrNotFound = errors.New("certificate not found")
	// ErrNotACME means the certificate is managed by hand.
	ErrNotACME = errors.New("not an ACME certificate")
	// ErrIssuerUnsupported means issuing through configured issuers is not built yet.
	ErrIssuerUnsupported = errors.New("issuing through a configured issuer is not available yet")
)

// CheckPolicy reports whether the certificate's consumer and profile permit it as they are now. If not,
// the error is a [domain.InvalidError].
func CheckPolicy(ctx context.Context, store port.InventoryRepository, cert *domain.Certificate) error {
	var consumer *domain.Consumer
	var profile *domain.Profile
	var err error
	if cert.ConsumerID != nil {
		if consumer, err = store.GetConsumer(ctx, *cert.ConsumerID); err != nil {
			return err
		}
		if consumer == nil {
			return port.ErrBadReference
		}
	}
	if cert.ProfileID != nil {
		if profile, err = store.GetProfile(ctx, *cert.ProfileID); err != nil {
			return err
		}
		if profile == nil {
			return port.ErrBadReference
		}
	}
	return domain.CheckPolicy(cert, consumer, profile)
}

// Enqueue queues an issue or renewal requested by the caller. If one is already waiting, such as
// for a retry, it runs now instead. It returns [ErrInProgress] if one has started.
func (s *Service) Enqueue(ctx context.Context, tenant domain.TenantID, id uuid.UUID, kind domain.JobKind) (*domain.Job, error) {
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
	if cert.ProviderKind != domain.ProviderKindACME {
		return nil, ErrNotACME
	}
	if cert.IssuerID != nil {
		return nil, ErrIssuerUnsupported
	}
	latest, err := repo.GetLatestVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	j := &domain.Job{
		Kind: kind, SubjectID: id, MaxAttempts: maxAttempts, RunAt: s.now(),
		RequestedBy: auth.Actor(ctx), TraceParent: jobs.TraceParent(ctx),
		Baseline: versionID(latest),
	}
	if err := repo.EnqueueJob(ctx, j); err != nil {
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
			return s.RenewACMEIfDue(ctx, j.TenantID, j.SubjectID, defaultLead)
		},
	}
}

// obtainOnce makes a job safe to run again: a certificate newer than the job's baseline means an
// earlier run succeeded, but its worker died or lost the job before saying so.
func (s *Service) obtainOnce(ctx context.Context, j *domain.Job, renew bool) error {
	err := s.runObtain(ctx, j.TenantID, j.SubjectID, renew, func(_ *domain.Certificate, latest *domain.CertificateVersion) decision {
		if versionID(latest) != j.Baseline {
			return alreadyDone
		}
		return proceed
	})
	return s.jobError(ctx, j, err)
}

func (s *Service) jobError(ctx context.Context, j *domain.Job, err error) error {
	var invalid domain.InvalidError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInProgress):
		return jobs.Postpone(err, s.now().Add(busyDelay))
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrNotACME), errors.Is(err, ErrIssuerUnsupported), errors.As(err, &invalid):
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
