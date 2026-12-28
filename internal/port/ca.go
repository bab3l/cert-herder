package port

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// CARepository persists the CAs of built-in issuers and what they signed.
type CARepository interface {
	// ListAuthorities returns those of an issuer, with roots, oldest first.
	ListAuthorities(ctx context.Context, issuerID uuid.UUID, now time.Time) ([]domain.Authority, error)
	GetAuthority(ctx context.Context, id uuid.UUID) (*domain.Authority, error)
	// GetAuthorityKey decrypts a CA's private key. It returns nil if there is none.
	GetAuthorityKey(ctx context.Context, id uuid.UUID) ([]byte, error)
	// CreateAuthorities stores CAs, the root before what it signed, and records the certificates that roots
	// signed. It returns [ErrExists] if there is a CA with the same key, or in the tenant one with the same subject.
	CreateAuthorities(ctx context.Context, list []*domain.Authority, signed []domain.IssuedCertificate) error
	// CompleteAuthority stores the certificate of a pending authority, which becomes ready. It returns [ErrExists] if
	// another has the same subject.
	CompleteAuthority(ctx context.Context, a *domain.Authority) error
	// ActivateAuthority makes a ready authority the one that signs, and retires the present one. It returns
	// [ErrChanged] if it is not ready.
	ActivateAuthority(ctx context.Context, issuerID, id uuid.UUID, now time.Time) error
	// RevokeAuthority retires the authority, and revokes its certificate at the root if that is here. It
	// returns [ErrChanged] if it was revoked already or is pending.
	RevokeAuthority(ctx context.Context, a *domain.Authority, reason domain.RevocationReason, now time.Time) error
	// DeleteAuthority also deletes the records of what it signed, and its root if that signed no other. Unless
	// forced, it returns [ErrInUse] if that would destroy something of use.
	DeleteAuthority(ctx context.Context, issuerID, id uuid.UUID, force bool, now time.Time) error
	// MarkKeyExported returns [ErrChanged] unless id is a root whose key is here and was never exported.
	MarkKeyExported(ctx context.Context, id uuid.UUID, now time.Time) error
	// DeleteRootKey stores the root's last CRL and deletes its key.
	DeleteRootKey(ctx context.Context, id uuid.UUID, now time.Time, sign SignCRL) error

	// RecordIssued must be called before a signed certificate is given to anybody. It returns [ErrChanged] if
	// the authority may not sign any more, and [ErrCompromisedKey] for a key that KeyCompromised reports.
	RecordIssued(ctx context.Context, i *domain.IssuedCertificate) error
	// ListIssued returns the certificates of an issuer's CAs that expire after the given time, newest first.
	ListIssued(ctx context.Context, issuerID uuid.UUID, expireAfter time.Time) ([]domain.IssuedCertificate, error)
	// FindIssued returns those of any issuer with the serial number.
	FindIssued(ctx context.Context, serial string) ([]domain.IssuedCertificate, error)
	// RevokeIssued also makes the CRL due, and does what [CertificateRepository.MarkVersionRevoked] says. It returns
	// false if the certificate was revoked before.
	RevokeIssued(ctx context.Context, authorityID uuid.UUID, serial string, reason domain.RevocationReason, now time.Time) (bool, error)
	// PublishCRL signs and stores the CRL if it is due, and reports whether it did. Only one replica at a time
	// does so for an authority, and a number that sign was given is not given again once its CRL is stored.
	PublishCRL(ctx context.Context, authorityID uuid.UUID, now time.Time, sign SignCRL) (bool, error)
}

// SignCRL makes the CRL that follows the one with the number last. It must not use the store.
type SignCRL func(last int64, revoked []domain.IssuedCertificate) (*domain.SignedCRL, error)

// ErrNoTrustedCA means that an issuer has no CA certificate that anybody should trust.
var ErrNoTrustedCA = errors.New("the issuer has no CA to trust: none was added yet, or all were revoked, removed or have expired. Whoever has an older trust bundle must stop using it")

// CRLSource finds CRLs across all tenants.
type CRLSource interface {
	// ListDueCRLs leaves out CAs that have expired.
	ListDueCRLs(ctx context.Context, now time.Time) ([]domain.DueCRL, error)
	// GetCRL returns the DER form of a CRL by its public name, or nil.
	GetCRL(ctx context.Context, crlID string) ([]byte, error)
	// CountAuthorities covers the CAs that have a certificate.
	CountAuthorities(ctx context.Context) ([]domain.AuthorityCount, error)
}
