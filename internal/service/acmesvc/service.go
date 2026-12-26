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
	Repo   port.CertRequestRepository
	Issuer port.Issuer
	Sinks  []port.CertificateSink
	Jobs   port.JobRepository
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

// ErrInProgress means another issuance or renewal is running for the same request.
var ErrInProgress = errors.New("issuance already in progress for this request")

func (s *Service) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// IssueACME obtains a certificate for the request (initial issue or operator-triggered).
func (s *Service) IssueACME(ctx context.Context, id uuid.UUID) error {
	return s.runObtain(ctx, id, false, nil)
}

// RenewACME replaces the certificate, with a new private key.
func (s *Service) RenewACME(ctx context.Context, id uuid.UUID) error {
	return s.runObtain(ctx, id, true, nil)
}

// RenewACMEIfDue renews only if the request is still due once its lock is held. It does nothing,
// without error, if another worker has renewed it, is renewing it, or just failed. The scheduler decides from a list that may be
// out of date by the time it reaches a request, so the decision is repeated under the lock.
func (s *Service) RenewACMEIfDue(ctx context.Context, id uuid.UUID, defaultLead time.Duration) error {
	err := s.runObtain(ctx, id, true, func(req *domain.CertRequest, latest *domain.CertificateIssuance) decision {
		if !req.RenewalEnabled || req.ProviderKind != domain.ProviderKindACME || latest == nil {
			return notDue
		}
		if domain.ShouldRenewACME(domain.ACMERenewalScanRow{
			RequestID:          id,
			NotBefore:          latest.NotBefore,
			NotAfter:           latest.NotAfter,
			SunsetAt:           req.SunsetAt,
			RenewalLeadSeconds: req.RenewalLeadSeconds,
			NextAttemptAt:      req.RenewalNextAttemptAt,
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

// decision is the outcome of a check made while holding the request's lock.
type decision int

const (
	proceed     decision = iota
	notDue               // leave the request as it is
	alreadyDone          // an earlier run finished the work but could not record it
)

// runObtain holds the per-request lock around one issuance. Once started, the work no longer
// depends on the caller's context: abandoning an order midway could lose a certificate the CA
// has already issued, or leave the request stuck in "renewing".
//
// A nil check means the caller wants the work done regardless of timing.
func (s *Service) runObtain(ctx context.Context, id uuid.UUID, renew bool,
	check func(*domain.CertRequest, *domain.CertificateIssuance) decision,
) (err error) {
	if s == nil || s.Repo == nil || s.Issuer == nil {
		return fmt.Errorf("acme service not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)

	started := s.now()
	claimed, err := s.Repo.ClaimRenewal(ctx, id, started, started.Add(-s.staleAfter()))
	if err != nil {
		return err
	}
	// Read after claiming, so the request reflects any issuance that just finished.
	req, err := s.Repo.GetCertRequest(ctx, id)
	if err != nil {
		return err
	}
	if req == nil {
		return ErrNotFound
	}
	if !claimed {
		return ErrInProgress
	}
	attempted := false
	var notAfter time.Time
	defer func() {
		failures, next := req.RenewalFailures, req.RenewalNextAttemptAt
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
		if ferr := s.Repo.FinishRenewal(fctx, id, started, failures, next); ferr != nil {
			err = errors.Join(err, fmt.Errorf("release issuance lock: %w", ferr))
		}
	}()
	if req.ProviderKind != domain.ProviderKindACME {
		return ErrNotACME
	}
	latest, err := s.Repo.GetLatestIssuance(ctx, id)
	if err != nil {
		return err
	}
	if latest != nil {
		notAfter = latest.NotAfter
	}
	if check != nil {
		switch check(req, latest) {
		case notDue:
			return nil
		case alreadyDone:
			attempted = true
			return s.Repo.SetStatus(ctx, id, domain.StatusIssued)
		}
	}
	attempted = true
	return s.obtainSafely(ctx, req, renew)
}

// obtainSafely turns a panic into an error, so that it counts as a failure and backs off.
func (s *Service) obtainSafely(ctx context.Context, req *domain.CertRequest, renew bool) (err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("issuance panicked", "request_id", req.ID, "panic", p, "stack", string(debug.Stack()))
			_ = s.Repo.SetStatus(ctx, req.ID, domain.StatusFailed)
			err = errors.New("internal error")
		}
	}()
	return s.obtainLocked(ctx, req, renew)
}

func (s *Service) obtainLocked(ctx context.Context, req *domain.CertRequest, renew bool) error {
	id := req.ID
	prev := req.Status
	if err := s.Repo.SetStatus(ctx, id, domain.StatusRenewing); err != nil {
		return err
	}

	_ = s.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalStart,
		ResourceType: "cert_request",
		ResourceID:   id.String(),
		Details:      map[string]string{"renew": fmt.Sprint(renew), "previous_status": string(prev)},
	})

	// Half the lock lifetime leaves room to store and deliver before the lock goes stale.
	octx, cancel := context.WithTimeout(ctx, s.staleAfter()/2)
	defer cancel()
	var issued *port.IssuedCertificate
	var err error
	if renew {
		issued, err = s.Issuer.Renew(octx, req)
	} else {
		issued, err = s.Issuer.Issue(octx, req)
	}
	if err != nil {
		_ = s.Repo.SetStatus(ctx, id, domain.StatusFailed)
		_ = s.Audit.Log(ctx, domain.AuditEvent{
			Actor:        auth.Actor(ctx),
			Action:       domain.AuditRenewalFail,
			ResourceType: "cert_request",
			ResourceID:   id.String(),
			Details:      map[string]string{"error": err.Error()},
		})
		return err
	}

	leaf, err := x509.ParseCertificate(pemBlockDER(issued.CertificatePEM))
	if err != nil {
		_ = s.Repo.SetStatus(ctx, id, domain.StatusFailed)
		return fmt.Errorf("parse issued leaf: %w", err)
	}

	iss := &domain.CertificateIssuance{
		RequestID:     id,
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		LeafPEM:       issued.CertificatePEM,
		ChainPEM:      issued.ChainPEM,
		PrivateKeyPEM: issued.PrivateKeyPEM,
		ProviderKind:  req.ProviderKind,
		ACMEProvider:  req.ACMEProvider,
		CustomACMEURL: req.CustomACMEURL,
		ChallengeType: req.ChallengeType,
	}
	if err := s.Repo.InsertCertificateIssuance(ctx, iss); err != nil {
		_ = s.Repo.SetStatus(ctx, id, domain.StatusFailed)
		return err
	}

	if err := s.Repo.SetStatus(ctx, id, domain.StatusIssued); err != nil {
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
			_ = s.Audit.Log(ctx, domain.AuditEvent{
				Actor:        auth.Actor(ctx),
				Action:       domain.AuditStorageWrite,
				ResourceType: "cert_request",
				ResourceID:   id.String(),
				Details:      map[string]string{"sink": sink.Name(), "error": werr.Error()},
			})
		}
	}

	_ = s.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertIssuance,
		ResourceType: "cert_request",
		ResourceID:   id.String(),
		Details: map[string]string{
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339),
			"renew":     fmt.Sprint(renew),
		},
	})
	_ = s.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalComplete,
		ResourceType: "cert_request",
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
