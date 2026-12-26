package acmesvc

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Service runs ACME issuance and writes results to the store and optional sinks.
type Service struct {
	Store port.Stores
	// Issuer returns the issuer to use for a tenant, so that CA accounts are never shared.
	Issuer func(domain.TenantID) port.Issuer
	Sinks  []port.CertificateSink
	Wake   func() // optional; tells a local worker that a job was queued
	Audit  *audit.Logger
	Clock  clock.Clock
	// StaleAfter is how long an issuance lock is honoured before another worker may take over.
	// Zero uses defaultStaleAfter.
	StaleAfter time.Duration
}

const (
	defaultStaleAfter = 30 * time.Minute
	persistTimeout    = 30 * time.Second
)

// ErrInProgress means another issuance or renewal is running for the same certificate.
var ErrInProgress = errors.New("issuance already in progress for this certificate")

func (s *Service) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// IssueACME obtains a certificate for the certificate (initial issue or operator-triggered).
func (s *Service) IssueACME(ctx context.Context, tenant domain.TenantID, id uuid.UUID) error {
	return s.runObtain(ctx, tenant, id, false, nil)
}

// RenewACME replaces the certificate, with a new private key.
func (s *Service) RenewACME(ctx context.Context, tenant domain.TenantID, id uuid.UUID) error {
	return s.runObtain(ctx, tenant, id, true, nil)
}

// RenewACMEIfDue renews only if the certificate is still due once its lock is held. It does nothing,
// without error, if another worker has renewed it, is renewing it, or just failed. The scheduler decides from a list that may be
// out of date by the time it reaches a certificate, so the decision is repeated under the lock.
func (s *Service) RenewACMEIfDue(ctx context.Context, tenant domain.TenantID, id uuid.UUID, defaultLead time.Duration) error {
	err := s.runObtain(ctx, tenant, id, true, func(cert *domain.Certificate, latest *domain.CertificateVersion) decision {
		if !cert.RenewalEnabled || cert.ProviderKind != domain.ProviderKindACME || cert.IssuerID != nil || latest == nil {
			return notDue
		}
		if domain.ShouldRenewACME(domain.RenewalCandidate{
			CertificateID:      id,
			NotBefore:          latest.NotBefore,
			NotAfter:           latest.NotAfter,
			SunsetAt:           cert.SunsetAt,
			RenewalLeadSeconds: cert.RenewalLeadSeconds,
			NextAttemptAt:      cert.RenewalNextAttemptAt,
		}, s.now(), defaultLead, time.Time{}) {
			return proceed
		}
		return notDue
	})
	if errors.Is(err, ErrInProgress) {
		return nil
	}
	return err
}

func (s *Service) staleAfter() time.Duration {
	if s.StaleAfter > 0 {
		return s.StaleAfter
	}
	return defaultStaleAfter
}

// decision is the outcome of a check made while holding the certificate's lock.
type decision int

const (
	proceed     decision = iota
	notDue               // leave the certificate as it is
	alreadyDone          // an earlier run finished the work but could not record it
)

// runObtain holds the certificate's lock around one issuance. Once started, the work no longer
// depends on the caller's context: abandoning an order midway could lose a certificate the CA
// has already issued, or leave the certificate stuck in "renewing".
//
// A nil check means the caller wants the work done regardless of timing.
func (s *Service) runObtain(ctx context.Context, tenant domain.TenantID, id uuid.UUID, renew bool,
	check func(*domain.Certificate, *domain.CertificateVersion) decision,
) (err error) {
	if s == nil || s.Store == nil || s.Issuer == nil {
		return fmt.Errorf("acme service not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)

	repo := s.Store.Tenant(tenant)
	started := s.now()
	claimed, err := repo.ClaimRenewal(ctx, id, started, started.Add(-s.staleAfter()))
	if err != nil {
		return err
	}
	// Read after claiming, so the certificate reflects any issuance that just finished.
	cert, err := repo.GetCertificate(ctx, id)
	if err != nil {
		return err
	}
	if cert == nil {
		return ErrNotFound
	}
	if !claimed {
		return ErrInProgress
	}
	attempted := false
	var notAfter time.Time
	defer func() {
		failures, next := cert.RenewalFailures, cert.RenewalNextAttemptAt
		switch {
		case !attempted:
		case err != nil:
			failures++
			now := s.now()
			t := now.Add(domain.RenewalRetryDelay(failures, now, notAfter))
			next = &t
		default:
			failures, next = 0, nil
		}
		fctx, cancel := context.WithTimeout(ctx, persistTimeout)
		defer cancel()
		if ferr := repo.FinishRenewal(fctx, id, started, failures, next); ferr != nil {
			err = errors.Join(err, fmt.Errorf("release issuance lock: %w", ferr))
		}
	}()
	if cert.ProviderKind != domain.ProviderKindACME {
		return ErrNotACME
	}
	if cert.IssuerID != nil {
		return ErrIssuerUnsupported
	}
	latest, err := repo.GetLatestVersion(ctx, id)
	if err != nil {
		return err
	}
	if latest != nil {
		notAfter = latest.NotAfter
	}
	if check != nil {
		switch check(cert, latest) {
		case notDue:
			return nil
		case alreadyDone:
			attempted = true
			return repo.SetStatus(ctx, id, domain.StatusIssued)
		}
	}
	if err := CheckPolicy(ctx, repo, cert); err != nil {
		// Not counted as an attempt: only a change by someone can help, not waiting.
		return errors.Join(err, s.recordFailure(ctx, repo, cert, err))
	}
	attempted = true
	return s.obtainSafely(ctx, repo, cert, renew)
}

// obtainSafely turns a panic into an error, so that it counts as a failure and backs off.
func (s *Service) obtainSafely(ctx context.Context, repo port.CertificateRepository, cert *domain.Certificate, renew bool) (err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("issuance panicked", "tenant_id", cert.TenantID, "certificate_id", cert.ID, "panic", p, "stack", string(debug.Stack()))
			_ = repo.SetStatus(ctx, cert.ID, domain.StatusFailed)
			err = errors.New("internal error")
		}
	}()
	return s.obtainLocked(ctx, repo, cert, renew)
}

func (s *Service) recordFailure(ctx context.Context, repo port.CertificateRepository, cert *domain.Certificate, cause error) error {
	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalFail,
		ResourceType: "certificate",
		ResourceID:   cert.ID.String(),
		Details:      map[string]string{"error": cause.Error()},
	})
	return repo.SetStatus(ctx, cert.ID, domain.StatusFailed)
}

func (s *Service) obtainLocked(ctx context.Context, repo port.CertificateRepository, cert *domain.Certificate, renew bool) error {
	id := cert.ID
	prev := cert.Status
	if err := repo.SetStatus(ctx, id, domain.StatusRenewing); err != nil {
		return err
	}

	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalStart,
		ResourceType: "certificate",
		ResourceID:   id.String(),
		Details:      map[string]string{"renew": fmt.Sprint(renew), "previous_status": string(prev)},
	})

	// Half the lock lifetime leaves room to store and deliver before the lock goes stale.
	octx, cancel := context.WithTimeout(ctx, s.staleAfter()/2)
	defer cancel()
	issuer := s.Issuer(cert.TenantID)
	var issued *port.IssuedCertificate
	var err error
	if renew {
		issued, err = issuer.Renew(octx, cert)
	} else {
		issued, err = issuer.Issue(octx, cert)
	}
	if err != nil {
		_ = s.recordFailure(ctx, repo, cert, err)
		return err
	}

	leaf, err := x509.ParseCertificate(pemBlockDER(issued.CertificatePEM))
	if err != nil {
		_ = repo.SetStatus(ctx, id, domain.StatusFailed)
		return fmt.Errorf("parse issued leaf: %w", err)
	}

	iss := &domain.CertificateVersion{
		CertificateID: id,
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		LeafPEM:       issued.CertificatePEM,
		ChainPEM:      issued.ChainPEM,
		PrivateKeyPEM: issued.PrivateKeyPEM,
		ProviderKind:  cert.ProviderKind,
		ACMEProvider:  cert.ACMEProvider,
		CustomACMEURL: cert.CustomACMEURL,
		ChallengeType: cert.ChallengeType,
	}
	if err := repo.InsertCertificateVersion(ctx, iss); err != nil {
		_ = repo.SetStatus(ctx, id, domain.StatusFailed)
		return err
	}

	if err := repo.SetStatus(ctx, id, domain.StatusIssued); err != nil {
		return err
	}

	st := port.StoredCertificate{
		CertificatePEM: issued.CertificatePEM,
		ChainPEM:       issued.ChainPEM,
		PrivateKeyPEM:  issued.PrivateKeyPEM,
	}
	for _, sink := range s.Sinks {
		if sink == nil {
			continue
		}
		if werr := sink.Write(ctx, id, st); werr != nil {
			_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
				Actor:        auth.Actor(ctx),
				Action:       domain.AuditStorageWrite,
				ResourceType: "certificate",
				ResourceID:   id.String(),
				Details:      map[string]string{"sink": sink.Name(), "error": werr.Error()},
			})
		}
	}

	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertIssuance,
		ResourceType: "certificate",
		ResourceID:   id.String(),
		Details: map[string]string{
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339),
			"renew":     fmt.Sprint(renew),
		},
	})
	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalComplete,
		ResourceType: "certificate",
		ResourceID:   id.String(),
	})
	return nil
}

func pemBlockDER(pemBytes []byte) []byte {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return nil
	}
	return b.Bytes
}
