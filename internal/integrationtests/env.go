//go:build integration

package integrationtests

import (
	"os"
	"testing"
)

const (
	// EnvLetsEncryptDomain is the DNS name to validate on Let's Encrypt staging (dns-01).
	EnvLetsEncryptDomain = "CERT_HERDER_INTEGRATION_LE_DOMAIN"
	// EnvRoute53HostedZoneID is the Route 53 hosted zone ID (e.g. Z...) for LE DNS-01 tests.
	EnvRoute53HostedZoneID = "CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID"
	// EnvACMEContact is optional mailto contact for ACME account registration (Let's Encrypt rejects @example.com).
	// Example: you@yourdomain.com or mailto:you@yourdomain.com. If unset, defaults to hostmaster@<LE domain>.
	EnvACMEContact = "CERT_HERDER_INTEGRATION_ACME_CONTACT"
)

// SkipUnlessEnv skips the test if the given environment variable is empty after trimming spaces.
func SkipUnlessEnv(t *testing.T, key string) {
	t.Helper()
	if os.Getenv(key) == "" {
		t.Skipf("set %s to run this test", key)
	}
}
