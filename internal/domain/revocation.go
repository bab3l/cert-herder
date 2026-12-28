package domain

import (
	"time"

	"github.com/google/uuid"
)

// RevocationReason says why a certificate is no longer to be trusted, as in RFC 5280.
type RevocationReason string

const (
	RevokedUnspecified          RevocationReason = "unspecified"
	RevokedKeyCompromise        RevocationReason = "key_compromise"
	RevokedAffiliationChanged   RevocationReason = "affiliation_changed"
	RevokedSuperseded           RevocationReason = "superseded"
	RevokedCessationOfOperation RevocationReason = "cessation_of_operation"
	RevokedPrivilegeWithdrawn   RevocationReason = "privilege_withdrawn"
)

var revocationCodes = map[RevocationReason]int{
	RevokedUnspecified: 0, RevokedKeyCompromise: 1, RevokedAffiliationChanged: 3, RevokedSuperseded: 4,
	RevokedCessationOfOperation: 5, RevokedPrivilegeWithdrawn: 9,
}

// Code returns the number that CRLs use.
func (r RevocationReason) Code() int { return revocationCodes[r] }

// Validate checks that the reason is known.
func (r RevocationReason) Validate() error {
	if _, ok := revocationCodes[r]; !ok {
		return invalidf("reason must be unspecified, key_compromise, affiliation_changed, superseded, cessation_of_operation or privilege_withdrawn")
	}
	return nil
}

// Revocation is what CAs have to be told after somebody decided to revoke a certificate. The decision is stored
// already, so telling them can be repeated.
type Revocation struct {
	// Version is the one that was asked for. It is nil if the certificate was named by its serial number.
	Version *CertificateVersion
	// Certificates starts with the one of Version.
	Certificates []AffectedCertificate
	// Issued are certificates from built-in CAs that no version has: it was deleted, or thrown away.
	Issued []IssuedCertificate
}

// RevocationRetryDelay is how long to wait before asking a CA again to confirm a revocation, after the given number
// of times in the background.
func RevocationRetryDelay(attempts int) time.Duration {
	return min(time.Minute<<min(attempts, 6), time.Hour)
}

// AffectedCertificate has versions that are not to be trusted any more. None in its lists has expired or was
// revoked before.
type AffectedCertificate struct {
	ID     uuid.UUID
	Name   string
	Revoke []CertificateVersion
	// StillValid are versions with a compromised key that no CA can be told about, and for a certificate that was
	// asked for also those that are not concerned.
	StillValid []CertificateVersion
}
