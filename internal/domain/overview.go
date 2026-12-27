package domain

import "github.com/google/uuid"

// CertificateOverview is a certificate as a list shows it: where it stands, without the details.
type CertificateOverview struct {
	// RenewalCandidate has no VersionID if nothing was issued yet.
	RenewalCandidate
	Name           string
	Domains        []string
	ProviderKind   ProviderKind
	KeyExposed     bool
	RenewalEnabled bool
	Failures       int // to issue, since it last worked
	// JobState is that of issuing that is under way, or empty.
	JobState JobState
	// JobError is why issuing last failed. It may since have worked: see Failing.
	JobError string
	// Undelivered lists the destinations that do not have the current version.
	Undelivered []Undelivered
}

// Undelivered is a destination that does not have a certificate's current version as it should.
type Undelivered struct {
	DestinationID uuid.UUID
	State         DeliveryState
	LastError     string // empty if nothing went wrong yet
}

// Failing reports whether issuing failed and has not worked since.
func (o *CertificateOverview) Failing() bool { return o.Failures > 0 || o.Status == StatusFailed }
