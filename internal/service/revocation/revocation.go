// Package revocation tells CAs which certificates to revoke, and repeats it until they confirm.
package revocation

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/ca"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
)

// errNoIssuer is for a version whose issuer was deleted, although it could be needed for this.
var errNoIssuer = domain.InvalidError("the issuer that signed this version was deleted here; revoke it at the CA itself")

// Service tells CAs about revocations that are stored as pending.
type Service struct {
	CA *ca.Service
	// Signer returns the CA of an internal issuer. store is that of the issuer's tenant.
	Signer func(ctx context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error)

	// Only the jobs need these.
	Store port.Stores
	Audit *audit.Logger
}

// Revoke has a version revoked by the CA that signed it, and records that. down has the issuers that need not be
// asked again, because they failed.
func (s *Service) Revoke(ctx context.Context, store port.TenantStore, v *domain.CertificateVersion, reason domain.RevocationReason, down map[uuid.UUID]error) error {
	// First here, as a built-in CA may also have signed what was uploaded.
	_, err := s.CA.RevokeCertificate(ctx, store, v.LeafPEM, reason)
	if !errors.Is(err, port.ErrNotSupported) {
		return err
	}
	if v.IssuerID == nil {
		return errNoIssuer
	}
	if err := down[*v.IssuerID]; err != nil {
		return err
	}
	i, err := store.GetIssuer(ctx, *v.IssuerID)
	if err != nil {
		return err
	}
	if i == nil || i.Type.ProviderKind() != domain.ProviderKindInternal {
		return errNoIssuer
	}
	signer, err := s.Signer(ctx, store, i)
	if err == nil {
		err = signer.Revoke(ctx, v.LeafPEM, reason)
	}
	if err != nil {
		var failed port.CAError
		if errors.As(err, &failed) {
			down[*v.IssuerID] = err
		}
		return err
	}
	return store.MarkVersionRevoked(ctx, v.Fingerprint, reason, time.Now())
}

// JobHandlers returns the job kinds this service runs.
func (s *Service) JobHandlers() map[domain.JobKind]jobs.Handler {
	return map[domain.JobKind]jobs.Handler{domain.JobCertRevoke: s.repeat}
}

// repeat tells the CA again. Somebody may do the same by hand at the same time, which does no harm. Even a refusal is
// tried again until the version expires, as someone can change what the CA permits.
func (s *Service) repeat(ctx context.Context, j *domain.Job) error {
	store := s.Store.Tenant(j.TenantID)
	v, err := store.PendingRevocation(ctx, j.SubjectID)
	if err == nil {
		if v == nil || !time.Now().Before(v.NotAfter) {
			return nil
		}
		err = s.Revoke(ctx, store, v, v.RevocationReason, map[uuid.UUID]error{})
	}
	if errors.Is(err, errNoIssuer) {
		return jobs.Permanent(err)
	}
	if err != nil {
		return jobs.RetryAt(err, time.Now().Add(domain.RevocationRetryDelay(j.Attempts)))
	}
	_ = s.Audit.Log(ctx, j.TenantID, domain.AuditEvent{
		Actor: auth.Actor(ctx), Action: domain.AuditCertRevoke, ResourceType: "certificate", ResourceID: v.CertificateID.String(),
		Details: map[string]string{"version_id": v.ID.String(), "serial": v.Serial, "reason": string(v.RevocationReason), "attempt": "in the background"},
	})
	return nil
}
