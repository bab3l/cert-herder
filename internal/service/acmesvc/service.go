package acmesvc

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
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
	Audit  *audit.Logger
	Clock  clock.Clock
}

func (s *Service) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// IssueACME obtains a certificate for the request (initial issue or operator-triggered).
func (s *Service) IssueACME(ctx context.Context, id uuid.UUID) error {
	return s.runObtain(ctx, id, false)
}

// RenewACME renews using the stored certificate private key; sets renewal_started while in flight.
func (s *Service) RenewACME(ctx context.Context, id uuid.UUID) error {
	now := s.now()
	if err := s.Repo.SetRenewalStarted(ctx, id, &now); err != nil {
		return err
	}
	defer func() { _ = s.Repo.SetRenewalStarted(ctx, id, nil) }()
	return s.runObtain(ctx, id, true)
}

func (s *Service) runObtain(ctx context.Context, id uuid.UUID, renew bool) error {
	if s == nil || s.Repo == nil || s.Issuer == nil {
		return fmt.Errorf("acme service not configured")
	}
	req, err := s.Repo.GetCertRequest(ctx, id)
	if err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("cert request not found")
	}
	if req.ProviderKind != domain.ProviderKindACME {
		return fmt.Errorf("not an ACME request")
	}

	prev := req.Status
	req.Status = domain.StatusRenewing
	req.UpdatedAt = s.now()
	if err := s.Repo.UpdateCertRequest(ctx, req); err != nil {
		return err
	}

	_ = s.Audit.Log(ctx, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalStart,
		ResourceType: "cert_request",
		ResourceID:   id.String(),
		Details:      map[string]string{"renew": fmt.Sprint(renew), "previous_status": string(prev)},
	})

	var issued *port.IssuedCertificate
	if renew {
		issued, err = s.Issuer.Renew(ctx, req)
	} else {
		issued, err = s.Issuer.Issue(ctx, req)
	}
	if err != nil {
		req.Status = domain.StatusFailed
		req.UpdatedAt = s.now()
		_ = s.Repo.UpdateCertRequest(ctx, req)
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
		req.Status = domain.StatusFailed
		_ = s.Repo.UpdateCertRequest(ctx, req)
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
		req.Status = domain.StatusFailed
		_ = s.Repo.UpdateCertRequest(ctx, req)
		return err
	}

	req.Status = domain.StatusIssued
	req.UpdatedAt = s.now()
	if err := s.Repo.UpdateCertRequest(ctx, req); err != nil {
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
