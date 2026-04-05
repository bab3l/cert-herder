package domain

import (
	"time"

	"github.com/google/uuid"
)

// CertRequest is a unit of work for obtaining or rotating a certificate.
type CertRequest struct {
	ID                 uuid.UUID
	Name               string
	ProviderKind       ProviderKind
	ACMEProvider       ACMEProviderName
	CustomACMEURL      string
	ChallengeType      ChallengeType
	Domains            []string
	Status             CertRequestStatus
	Metadata           map[string]string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	RenewalEnabled     bool
	SunsetAt           *time.Time
	RenewalLeadSeconds *int
	RenewalStartedAt   *time.Time
}

// CertificateIssuance is one successful (or stored) issuance for a cert request.
type CertificateIssuance struct {
	ID            uuid.UUID
	RequestID     uuid.UUID
	NotBefore     time.Time
	NotAfter      time.Time
	LeafPEM       []byte
	ChainPEM      []byte
	PrivateKeyPEM []byte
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
