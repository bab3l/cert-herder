package domain

// ProviderKind says how a certificate is obtained.
type ProviderKind string

const (
	ProviderKindACME   ProviderKind = "acme"
	ProviderKindManual ProviderKind = "manual"
	// ProviderKindInternal is for certificates from an issuer that is a CA of our own, such as [IssuerBuiltin].
	ProviderKindInternal ProviderKind = "internal"
)

// Automatic reports whether cert-herder obtains and renews such certificates by itself.
func (k ProviderKind) Automatic() bool { return k == ProviderKindACME || k == ProviderKindInternal }

// ACMEProviderName identifies a built-in or custom ACME directory configuration.
type ACMEProviderName string

const (
	ACMELetsEncrypt        ACMEProviderName = "letsencrypt"
	ACMELetsEncryptStaging ACMEProviderName = "letsencrypt_staging"
	ACMEZeroSSL            ACMEProviderName = "zerossl"
	ACMEGoogleTrust        ACMEProviderName = "google_trust_services"
	// ACMEGoogleTrustTest is Google's public ACME test directory (untrusted); see catalog URL.
	ACMEGoogleTrustTest ACMEProviderName = "google_trust_test"
	ACMESectigoDV       ACMEProviderName = "sectigo_dv"
	ACMESSLcomDV_RSA    ACMEProviderName = "sslcom_dv_rsa"
	ACMEDigiCert        ACMEProviderName = "digicert"
	ACMECustom          ACMEProviderName = "custom"
)

// KnownACMEProvider reports whether certificates can be ordered from the provider. Certificates
// created by older versions may name one that has since been removed.
func KnownACMEProvider(name ACMEProviderName) bool {
	switch name {
	case ACMELetsEncrypt, ACMELetsEncryptStaging, ACMEZeroSSL, ACMEGoogleTrust, ACMEGoogleTrustTest,
		ACMESectigoDV, ACMESSLcomDV_RSA, ACMEDigiCert, ACMECustom:
		return true
	}
	return false
}

// ChallengeType is used for ACME domain validation.
type ChallengeType string

const (
	ChallengeDNS01  ChallengeType = "dns-01"
	ChallengeHTTP01 ChallengeType = "http-01"
)

// CertificateStatus is the lifecycle state of a managed certificate.
type CertificateStatus string

const (
	StatusDraft    CertificateStatus = "draft"
	StatusPending  CertificateStatus = "pending_validation"
	StatusIssued   CertificateStatus = "issued"
	StatusFailed   CertificateStatus = "failed"
	StatusRenewing CertificateStatus = "renewing"
	StatusRevoked  CertificateStatus = "revoked"
)
