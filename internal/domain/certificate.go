package domain

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"time"

	"github.com/google/uuid"
)

// CertificateSource says where a certificate first came from.
type CertificateSource string

const (
	SourceACME     CertificateSource = "acme"
	SourceManual   CertificateSource = "manual"
	SourceImported CertificateSource = "imported"
	SourceInternal CertificateSource = "internal"
)

// Certificate is a managed certificate: what to issue, for whom and where to deliver it. The issued
// certificates themselves are its versions.
type Certificate struct {
	ID            uuid.UUID
	TenantID      TenantID // set by the store
	Name          string
	ProviderKind  ProviderKind
	ACMEProvider  ACMEProviderName
	CustomACMEURL string
	ChallengeType ChallengeType
	Domains       []string
	// Revision counts updates. An update must carry the revision that it is based on.
	Revision int64
	// Status changes only through the repository's SetStatus once the certificate exists.
	Status   CertificateStatus
	Metadata map[string]string

	ConsumerID *uuid.UUID
	// ConsumerRevision is that of the consumer whose name is in the destinations' paths. The store refuses
	// paths made from an older one. It is 0 when read from the store.
	ConsumerRevision int64
	ProfileID        *uuid.UUID
	IssuerID         *uuid.UUID // nil uses the ACME settings above and the environment
	Destinations     []CertificateDestination
	Source           CertificateSource
	// KeyExposed marks a private key that others may have, such as one that was kept in Git.
	KeyExposed bool

	CreatedAt          time.Time
	UpdatedAt          time.Time
	RenewalEnabled     bool
	SunsetAt           *time.Time
	RenewalLeadSeconds *int

	// The fields below are written only by the repository's methods for the issuance lock. While work is in
	// progress, RenewalFailures counts it as failed, in case it is interrupted.
	RenewalStartedAt     *time.Time
	RenewalFailures      int
	RenewalNextAttemptAt *time.Time
}

// CertificateDestination links a certificate to a destination.
type CertificateDestination struct {
	ID uuid.UUID
	// Path is where the certificate goes, expanded from the destination's template when the certificate
	// was saved. No other certificate has the same path there. Deliver to this path, rather than
	// expanding the template again.
	Path string
	// Revision is that of the destination whose template Path was made from, and is used like
	// ConsumerRevision.
	Revision int64
}

// ValidateSettings checks everything except the names, which certificates created by older versions
// may break.
func (c *Certificate) ValidateSettings(dev bool) error { return c.validate(dev, false) }

// ValidateUpdate is ValidateSettings for a change to old. A certificate from an older version may keep
// a provider that no longer exists as long as it is not to be renewed.
func (c *Certificate) ValidateUpdate(old *Certificate, dev bool) error {
	return c.validate(dev, !c.RenewalEnabled && c.ProviderKind == old.ProviderKind && c.ACMEProvider == old.ACMEProvider &&
		c.IssuerID == nil && old.IssuerID == nil)
}

func (c *Certificate) validate(dev, anyProvider bool) error {
	switch c.ProviderKind {
	case ProviderKindACME, ProviderKindManual:
	case ProviderKindInternal:
		if c.IssuerID == nil {
			return invalidf("a certificate with the provider_kind internal needs an issuer_id")
		}
		if c.ChallengeType != "" || c.ACMEProvider != "" || c.CustomACMEURL != "" {
			return invalidf("challenge_type, acme_provider and custom_acme_url are not for the provider_kind internal")
		}
	default:
		return invalidf("provider_kind must be acme, internal or manual")
	}
	switch c.ChallengeType {
	case "", ChallengeDNS01, ChallengeHTTP01:
	default:
		return invalidf("challenge_type must be dns-01 or http-01")
	}
	needsProvider := c.ProviderKind == ProviderKindACME && c.IssuerID == nil
	if !anyProvider && (needsProvider || c.ACMEProvider != "") && !KnownACMEProvider(c.ACMEProvider) {
		return invalidf("acme_provider must name an available ACME provider, such as letsencrypt")
	}
	if c.ACMEProvider == ACMECustom && c.CustomACMEURL == "" {
		return invalidf("custom_acme_url is required for the custom provider")
	}
	if c.CustomACMEURL != "" {
		if err := checkURL("custom_acme_url", c.CustomACMEURL, dev); err != nil {
			return err
		}
	}
	if len(c.Destinations) > maxItems || len(c.Metadata) > maxItems {
		return invalidf("at most %d destinations and metadata entries are allowed", maxItems)
	}
	if err := CheckTime("sunset_at", c.SunsetAt); err != nil {
		return err
	}
	return checkSeconds("renewal_lead_seconds", c.RenewalLeadSeconds)
}

// CertificateVersion is one issued, uploaded or imported certificate.
type CertificateVersion struct {
	ID            uuid.UUID
	CertificateID uuid.UUID
	NotBefore     time.Time
	NotAfter      time.Time
	LeafPEM       []byte
	ChainPEM      []byte
	// PrivateKeyPEM is only for storing a new version. Reading it back is a separate, deliberate call.
	PrivateKeyPEM []byte
	HasPrivateKey bool
	// NewKey is only for storing a version whose private key was made for it, and so is not exposed. The
	// certificate's KeyExposed is cleared together with storing it.
	NewKey bool
	// Reopen is only for storing a version although the certificate is revoked, which only a person may decide.
	Reopen bool
	// Lock is only for storing a version whose order needed the certificate's issuance lock. It is a value that the
	// holder gave the lock. Storing also ends the count of failures.
	Lock *time.Time
	// OrderedNames is only for storing a version that was ordered for these names of the certificate.
	OrderedNames []string
	// Fingerprint is the lower-case hex SHA-256 of the leaf's DER bytes, and Serial its lower-case hex
	// serial number. The store fills them in.
	Fingerprint string
	Serial      string
	// PublicKeyHash is the lower-case hex SHA-256 of the public key, or empty if the certificate cannot be read.
	// The store fills it in.
	PublicKeyHash string
	// Sequence numbers the versions of one certificate from 1. The store assigns it.
	Sequence int64
	// RenewAfter is when the CA suggests renewing (ARI), if it does.
	RenewAfter *time.Time
	// RenewCheckAt is when to ask the CA again. Nil means it was never asked.
	RenewCheckAt  *time.Time
	ProviderKind  ProviderKind
	ACMEProvider  ACMEProviderName
	CustomACMEURL string
	ChallengeType ChallengeType
	CreatedAt     time.Time
	// RevokedAt is set only if it was revoked here.
	RevokedAt *time.Time
	// RevocationPending is set if a revocation was decided that the CA has not confirmed.
	RevocationPending bool
	// RevocationReason is what somebody asked for, also while that is pending.
	RevocationReason RevocationReason
	// IssuerID is the issuer that signed it. The certificate may have another one by now, and this one may be
	// deleted. It is nil if there was none, and for ACME versions from before cert-herder stored it.
	IssuerID *uuid.UUID
}

// NeedsCSR reports whether the version was signed for a CSR that somebody sent, so that only they can renew it.
func (v *CertificateVersion) NeedsCSR() bool {
	return v.ProviderKind == ProviderKindInternal && !v.HasPrivateKey
}

// CSRBundle is generated for manual submission to an external CA.
type CSRBundle struct {
	PEM []byte
}

// LeafIdentity returns the fingerprint and serial number of a PEM certificate in the form that
// [CertificateVersion] uses, or empty strings if it cannot be parsed.
func LeafIdentity(leafPEM []byte) (fingerprint, serial string) {
	b, _ := pem.Decode(leafPEM)
	if b == nil {
		return "", ""
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", ""
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:]), c.SerialNumber.Text(16)
}
