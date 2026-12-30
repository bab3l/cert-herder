package acmesvc

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/crypto"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/signing"
)

// errNeedsCSR refuses to renew what only the holder of the private key can.
const errNeedsCSR = domain.InvalidError("the newest version was signed for a CSR, so its private key is not here: send a new CSR, or issue the certificate to have a new key made here")

// errRevoked ends every job for a certificate that was revoked: only a person may decide to have a new one.
const errRevoked = domain.InvalidError("the certificate is revoked; an operator can issue it again")

// errRetired refuses consumers a certificate that is not to be used any more.
const errRetired = domain.InvalidError("the certificate is past its sunset_at, so only an operator can have a CSR signed for it")

// SignCSR stores a new version for the public key in the CSR, without a private key. Everything else that the
// CSR asks for is ignored: names, usage and lifetime are those of the certificate and its profile. Only an operator
// can have one signed for a certificate that is revoked or out of use. versionID can be the zero UUID for a random one.
func (s *Service) SignCSR(ctx context.Context, tenant domain.TenantID, id, versionID uuid.UUID, csrPEM []byte, operator bool) (v *domain.CertificateVersion, err error) {
	csr, err := crypto.ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	// Once signed, the certificate must be stored, even if the caller has gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), orderTimeout)
	defer cancel()
	repo := s.Store.Tenant(tenant)
	lock, err := s.claim(ctx, repo, id)
	if err != nil {
		return nil, err
	}
	cert, err := repo.GetCertificate(ctx, id)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, ErrNotFound
	}
	if lock == nil {
		return nil, ErrInProgress
	}
	defer func() {
		failures, next := cert.RenewalFailures, cert.RenewalNextAttemptAt
		if err == nil {
			failures, next = 0, nil
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistTimeout)
		defer cancel()
		if ferr := repo.FinishRenewal(fctx, id, lock.first, "", failures, next); ferr != nil {
			err = notReleased(ctx, id, err, ferr)
		}
	}()
	if cert.ProviderKind != domain.ProviderKindInternal {
		return nil, domain.InvalidError("only an internal CA signs a CSR here, and this certificate has none as its issuer")
	}
	if !operator {
		if cert.Status == domain.StatusRevoked {
			return nil, errRevoked
		}
		if cert.SunsetAt != nil && !s.now().Before(*cert.SunsetAt) {
			return nil, errRetired
		}
	}
	profile, issuer, err := permitted(ctx, repo, cert)
	if err != nil {
		return nil, err
	}
	latest, err := repo.GetLatestVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	newKey := latest == nil || !crypto.CertificateHasKey(latest.LeafPEM, csr.PublicKey)
	hash, err := crypto.PublicKeyHash(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	compromised, err := repo.KeyCompromised(ctx, hash)
	if err != nil {
		return nil, err
	}
	if compromised || !newKey && cert.KeyExposed {
		return nil, domain.InvalidError(port.ErrCompromisedKey.Error())
	}
	r := port.SignRequest{CSR: csrPEM, CertificateID: id, Usage: domain.UsageServer}
	if profile != nil {
		if err := crypto.CheckKeyStrength(csr.PublicKey, profile.KeyType); err != nil {
			return nil, domain.InvalidError("the CSR's key " + err.Error())
		}
		r.Usage = profile.Usage
		if profile.LifetimeSeconds != nil {
			r.Lifetime = time.Duration(*profile.LifetimeSeconds) * time.Second
		}
	}
	if r.Names, err = signing.Names(cert); err != nil {
		return nil, err
	}
	signer, err := s.Signer(ctx, repo, issuer)
	if err != nil {
		return nil, err
	}
	lctx, stop := lock.keep(ctx)
	defer stop()
	signed, err := signer.Sign(lctx, r)
	stop()
	if err != nil {
		if errors.Is(context.Cause(lctx), port.ErrLockLost) {
			return nil, ErrInProgress
		}
		return nil, err
	}
	b, _ := pem.Decode(signed.CertificatePEM)
	if b == nil {
		return nil, errors.New("the CA's answer is not a certificate")
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the CA's answer is not usable: %w", err)
	}
	if !crypto.SameKey(leaf.PublicKey, csr.PublicKey) {
		return nil, errors.New("the CA's certificate is for another key than the CSR")
	}
	if err := checkLeaf(leaf, cert.Domains, r.Usage, s.now()); err != nil {
		return nil, err
	}
	if err := checkLifetime(leaf, r.Lifetime, s.now()); err != nil {
		return nil, err
	}
	v = &domain.CertificateVersion{
		ID: versionID, CertificateID: id, Lock: &lock.first, OrderedNames: cert.Domains, NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), LeafPEM: signed.CertificatePEM, ChainPEM: signed.ChainPEM,
		NewKey: newKey, Reopen: operator && cert.Status == domain.StatusRevoked, ProviderKind: cert.ProviderKind, IssuerID: cert.IssuerID, CreatedAt: s.now(),
	}
	if err := repo.InsertCertificateVersion(ctx, v); errors.Is(err, port.ErrCompromisedKey) {
		return nil, domain.InvalidError(err.Error())
	} else if errors.Is(err, port.ErrLockLost) {
		return nil, ErrInProgress
	} else if err != nil {
		return nil, orRevoked(err)
	}
	s.announce(ctx, cert)
	s.LogSigned(ctx, tenant, v)
	return v, nil
}

// LogSigned records in the audit log, once for each version, that it was signed for a CSR.
func (s *Service) LogSigned(ctx context.Context, tenant domain.TenantID, v *domain.CertificateVersion) {
	_ = s.Audit.Log(ctx, tenant, domain.AuditEvent{
		ID: domain.AuditEventID(v.ID, string(domain.AuditCSRSign)), Actor: auth.Actor(ctx), Action: domain.AuditCSRSign, ResourceType: "certificate", ResourceID: v.CertificateID.String(),
		Details: map[string]string{"version_id": v.ID.String(), "serial": v.Serial, "not_after": v.NotAfter.Format(time.RFC3339)},
	})
}
