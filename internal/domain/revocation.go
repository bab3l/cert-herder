package domain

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
