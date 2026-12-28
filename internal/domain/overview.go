package domain

import (
	"time"

	"github.com/google/uuid"
)

// CertificateOverview is a certificate as a list shows it: where it stands, without the details.
type CertificateOverview struct {
	// RenewalCandidate has no VersionID if nothing was issued yet.
	RenewalCandidate
	Name           string
	Domains        []string
	KeyExposed     bool
	RenewalEnabled bool
	Failures       int // to issue, since it last worked
	// JobState is that of issuing that is under way, or empty.
	JobState JobState
	// JobError is why issuing last failed. It may since have worked: see Failing.
	JobError string
	// Undelivered lists the destinations that do not have the current version.
	Undelivered []Undelivered
	Collection
}

// Collection says whether somebody has the current version. A version is collected when its private key is
// downloaded, or when it is delivered to a destination.
type Collection struct {
	// CollectedAt is when the current version was last collected, if it was.
	CollectedAt *time.Time
	// UncollectedSince is set if the current version has a key, was not collected, and replaces one that was:
	// whatever uses that one still has it. It is when the first version after that one was stored.
	UncollectedSince *time.Time
	// CollectedExpiresAt is when the last collected version expires, if UncollectedSince is set.
	CollectedExpiresAt *time.Time
	// RevocationPendingUntil is set if the CA has not confirmed the revocation of a version. It is when the last
	// such version expires, until when programs accept it.
	RevocationPendingUntil *time.Time
}

// UncollectedCount sums up the certificates that have an UncollectedSince, over all tenants.
type UncollectedCount struct {
	Total int64
	// FirstExpiry is the earliest CollectedExpiresAt, zero without any.
	FirstExpiry time.Time
}

// Undelivered is a destination that does not have a certificate's current version as it should.
type Undelivered struct {
	DestinationID uuid.UUID
	State         DeliveryState
	LastError     string // empty if nothing went wrong yet
}

// Failing reports whether issuing failed and has not worked since.
func (o *CertificateOverview) Failing() bool { return o.Failures > 0 || o.Status == StatusFailed }
