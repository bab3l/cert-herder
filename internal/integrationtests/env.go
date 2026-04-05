//go:build integration

package integrationtests

import (
	"encoding/json"
	"os"
	"strings"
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
	// EnvDatabaseURL overrides the Postgres DSN for stack-backed integration tests (optional).
	EnvDatabaseURL = "CERT_HERDER_DATABASE_URL"
	// EnvGoogleTestDomain is a DNS name for Google Trust ACME **test** directory (dns-01, real Route53).
	EnvGoogleTestDomain = "CERT_HERDER_INTEGRATION_GOOGLE_TEST_DOMAIN"
	// EnvGoogleTestWildcard is a single wildcard DNS name (e.g. *.svc.example.com) for Google test + Route53.
	EnvGoogleTestWildcard = "CERT_HERDER_INTEGRATION_GOOGLE_TEST_WILDCARD"
	// EnvGoogleTestMultiSAN is comma-separated FQDNs for a multi-SAN cert on Google test + Route53.
	EnvGoogleTestMultiSAN = "CERT_HERDER_INTEGRATION_GOOGLE_TEST_MULTI_SAN"
	// EnvLetsEncryptWildcard is a single wildcard name for LE **staging** + Route53 (optional).
	EnvLetsEncryptWildcard = "CERT_HERDER_INTEGRATION_LE_WILDCARD"
	// EnvLetsEncryptMultiSAN is comma-separated FQDNs for LE **staging** + Route53 (optional).
	EnvLetsEncryptMultiSAN = "CERT_HERDER_INTEGRATION_LE_MULTI_SAN"
	// EnvACMEEABJSON is JSON map of ACME directory URL -> { "kid", "hmac" } (same as server config).
	EnvACMEEABJSON = "CERT_HERDER_ACME_EAB_JSON"
)

// SkipUnlessEnv skips the test if the given environment variable is empty after trimming spaces.
func SkipUnlessEnv(t *testing.T, key string) {
	t.Helper()
	if os.Getenv(key) == "" {
		t.Skipf("set %s to run this test", key)
	}
}

// ACMEContactEmail returns an email address suitable for Let's Encrypt account registration
// (no mailto: prefix). Uses CERT_HERDER_INTEGRATION_ACME_CONTACT when set, otherwise
// hostmaster@<leDomain> with a trailing dot removed from the domain.
func ACMEContactEmail(leDomain string) string {
	raw := strings.TrimSpace(os.Getenv(EnvACMEContact))
	if raw != "" {
		raw = strings.TrimPrefix(strings.ToLower(raw), "mailto:")
		return raw
	}
	d := strings.TrimSuffix(strings.TrimSpace(leDomain), ".")
	return "hostmaster@" + d
}

// SkipUnlessEABForDirectoryURL skips unless CERT_HERDER_ACME_EAB_JSON contains an entry for directoryURL
// (Google Trust test/production ACME directories require EAB from gcloud publicca, etc.).
func SkipUnlessEABForDirectoryURL(t *testing.T, directoryURL string) {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(EnvACMEEABJSON))
	if raw == "" {
		t.Skipf("set %s with EAB for %q (e.g. gcloud publicca external-account-keys create)", EnvACMEEABJSON, directoryURL)
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Skipf("%s: invalid JSON: %v", EnvACMEEABJSON, err)
		return
	}
	want := strings.TrimRight(directoryURL, "/")
	for k := range m {
		if strings.TrimRight(k, "/") == want {
			return
		}
	}
	t.Skipf("%s must include a key for directory URL %q", EnvACMEEABJSON, directoryURL)
}
