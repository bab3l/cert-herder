package domain

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// AuthorityState says what a CA of a built-in issuer does.
type AuthorityState string

const (
	// AuthorityPending has a key and a CSR, and waits for a certificate from an offline root.
	AuthorityPending AuthorityState = "pending"
	// AuthorityReady is in the trust bundle, and does not sign yet.
	AuthorityReady AuthorityState = "ready"
	// AuthorityActive signs. An issuer has at most one.
	AuthorityActive AuthorityState = "active"
	// AuthorityRetired signs only CRLs, and is in the trust bundle as long as one of its certificates may be valid.
	AuthorityRetired AuthorityState = "retired"
)

// Authority is a CA certificate of a built-in issuer, or a root that signed one here.
type Authority struct {
	ID       uuid.UUID
	IssuerID uuid.UUID
	// Root marks a root that was made here. It signs authorities and is always ready.
	Root bool
	// RootID is that root for the authorities it signed.
	RootID *uuid.UUID
	State  AuthorityState
	// PublicKeyHash is unique, across all tenants too.
	PublicKeyHash string
	// SubjectKey is the subject for comparing it. It is unique in a tenant, because relying parties find CAs and
	// CRLs by the name.
	SubjectKey string
	// Imported marks a CA that was used elsewhere before, and may have signed what is not recorded here.
	Imported bool
	CSRPEM   []byte
	// CertificatePEM is empty while pending. ChainPEM goes from its issuer up to and including the root.
	CertificatePEM, ChainPEM []byte
	// PrivateKeyPEM is only for storing a new authority. Reading it back is a separate, deliberate call.
	PrivateKeyPEM []byte
	// HasKey is false for a root whose key was deleted.
	HasKey              bool
	NotBefore, NotAfter time.Time
	CreatedAt           time.Time
	ActivatedAt         *time.Time
	RetiredAt           *time.Time
	RevokedAt           *time.Time
	RevocationReason    RevocationReason
	KeyExportedAt       *time.Time
	// CRLID is the name in the public address of its CRL.
	CRLID         string
	CRLNumber     int64
	CRLNextUpdate *time.Time
	// Issued counts the certificates it signed, and Unexpired those that have not expired yet. Only
	// lists of authorities have them.
	Issued, Unexpired int64
}

// IssuedCertificate records a certificate that an authority signed. It outlives the certificate it is for.
type IssuedCertificate struct {
	AuthorityID uuid.UUID
	// Serial and Fingerprint are as in [CertificateVersion].
	Serial, Fingerprint string
	PublicKeyHash       string
	CertificateID       *uuid.UUID // nil for the certificate of an authority
	Names               []string
	NotBefore, NotAfter time.Time
	CreatedAt           time.Time
	RevokedAt           *time.Time
	RevocationReason    RevocationReason
}

// DueCRL is a CRL that has to be signed.
type DueCRL struct {
	TenantID    TenantID
	AuthorityID uuid.UUID
}

// SignedCRL is a CRL with the time by which relying parties want the next, and when to sign that.
type SignedCRL struct {
	DER                 []byte
	Number              int64
	NextUpdate, RenewAt time.Time
}

// AuthorityCount is what the metrics say about an authority.
type AuthorityCount struct {
	ID            uuid.UUID
	Root          bool
	State         AuthorityState
	NotBefore     time.Time
	NotAfter      time.Time
	CRLNextUpdate *time.Time // nil without a CRL that is still renewed
	Issued        int64
}

// BuiltinIssuerConfig is the configuration of an [IssuerBuiltin] issuer. Its CAs are authorities.
type BuiltinIssuerConfig struct {
	// CRLBaseURL replaces the service's public address in the addresses of CRLs.
	CRLBaseURL string `json:"crl_base_url,omitempty"`
}

// ValidateBuiltin checks a built-in issuer against its decoded configuration, and stores it in Config.
func (i *Issuer) ValidateBuiltin(c BuiltinIssuerConfig, _ bool) error {
	if err := CheckObjectName(i.Name); err != nil {
		return err
	}
	if c.CRLBaseURL != "" {
		// Plain HTTP is right for CRLs: they are signed, and checking one must not need another certificate.
		if err := checkURL("crl_base_url", c.CRLBaseURL, true); err != nil {
			return err
		}
	}
	if err := checkSecrets(i.Secrets); err != nil {
		return err
	}
	return setConfig(&i.Config, c)
}

// BuiltinConfig returns the configuration of a built-in issuer.
func (i *Issuer) BuiltinConfig() (BuiltinIssuerConfig, error) {
	var c BuiltinIssuerConfig
	if err := json.Unmarshal(i.Config, &c); err != nil {
		return c, fmt.Errorf("configuration of issuer %s: %w", i.Name, err)
	}
	return c, nil
}
