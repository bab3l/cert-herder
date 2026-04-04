package domain

import "testing"

// Guardrail tests: typed constants used in persistence and APIs must stay stable.
func TestProviderAndStatusConstants(t *testing.T) {
	if ProviderKindACME != "acme" || ProviderKindManual != "manual" {
		t.Fatal("provider kind drift")
	}
	if StatusDraft != "draft" || StatusIssued != "issued" {
		t.Fatal("status drift")
	}
	if ChallengeDNS01 != "dns-01" || ChallengeHTTP01 != "http-01" {
		t.Fatal("challenge type drift")
	}
	if ACMELetsEncrypt != "letsencrypt" {
		t.Fatal("acme name drift")
	}
}
