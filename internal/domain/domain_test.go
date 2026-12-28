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

func TestNormalizeNames_zones(t *testing.T) {
	for _, n := range []string{"::1%anything", "fe80::1%eth0", "::ffff:10.0.0.1%x y"} {
		if got, err := NormalizeNames([]string{n}); err == nil {
			t.Errorf("accepted %q as %q", n, got)
		}
	}
	if _, err := NormalizeNames([]string{"fe80::1", "10.0.0.1"}); err != nil {
		t.Error(err)
	}
}
