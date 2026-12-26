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
	// Status changes only through the repository's SetStatus once the certificate exists.
	Status   CertificateStatus
	Metadata map[string]string

	ConsumerID     *uuid.UUID
	ProfileID      *uuid.UUID
	IssuerID       *uuid.UUID // nil uses the ACME settings above and the environment
	DestinationIDs []uuid.UUID
	Source         CertificateSource
	// KeyExposed marks a private key that others may have, such as one that was kept in Git.
	KeyExposed bool

	CreatedAt          time.Time
	UpdatedAt          time.Time
	RenewalEnabled     bool
	SunsetAt           *time.Time
	RenewalLeadSeconds *int

	// The fields below are written only by the repository's ClaimRenewal and FinishRenewal.
	RenewalStartedAt     *time.Time
	RenewalFailures      int
	RenewalNextAttemptAt *time.Time
}

// ValidateSettings checks everything except the names, which certificates created by older versions
// may break.
func (c *Certificate) ValidateSettings(dev bool) error {
	if c.ProviderKind != ProviderKindACME && c.ProviderKind != ProviderKindManual {
		return invalidf("provider_kind must be acme or manual")
	}
	switch c.ChallengeType {
	case "", ChallengeDNS01, ChallengeHTTP01:
	default:
		return invalidf("challenge_type must be dns-01 or http-01")
	}
	if c.CustomACMEURL != "" {
		if err := checkURL("custom_acme_url", c.CustomACMEURL, dev); err != nil {
			return err
		}
	}
	if len(c.DestinationIDs) > maxItems || len(c.Metadata) > maxItems {
		return invalidf("at most %d destinations and metadata entries are allowed", maxItems)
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
	// Fingerprint is the lower-case hex SHA-256 of the leaf's DER bytes, and Serial its lower-case hex
	// serial number. The store fills them in.
	Fingerprint string
	Serial      string
	// RenewAfter is when the CA suggests renewing (ARI), if it does.
	RenewAfter    *time.Time
	ProviderKind  ProviderKind
	ACMEProvider  ACMEProviderName
	CustomACMEURL string
	ChallengeType ChallengeType
	CreatedAt     time.Time
}

// ManualCertArtifacts holds PEM material managed outside ACME.
type ManualCertArtifacts struct {
	CertificatePEM []byte
	ChainPEM       []byte
	PrivateKeyPEM  []byte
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
