package acme

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
)

func TestDirectoryURL_AllBuiltins(t *testing.T) {
	tests := []struct {
		name   domain.ACMEProviderName
		want   string
		custom string
	}{
		{domain.ACMELetsEncrypt, URLLetsEncrypt, ""},
		{domain.ACMELetsEncryptStaging, URLLetsEncryptStaging, ""},
		{domain.ACMEZeroSSL, URLZeroSSL, ""},
		{domain.ACMEGoogleTrust, URLGoogleTrust, ""},
		{domain.ACMEGoogleTrustTest, URLGoogleTrustTest, ""},
		{domain.ACMESectigoDV, URLSectigoDV, ""},
		{domain.ACMESSLcomDV_RSA, URLSSLcomDV_RSA, ""},
		{domain.ACMEDigiCert, URLDigiCert, ""},
		{domain.ACMECustom, "https://ca.example/acme", "https://ca.example/acme"},
	}
	for _, tc := range tests {
		got, err := DirectoryURL(tc.name, tc.custom)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestDirectoryURL_Unknown(t *testing.T) {
	_, err := DirectoryURL(domain.ACMEProviderName("unknown_ca"), "")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestDirectoryURL_CustomRequiresURL(t *testing.T) {
	_, err := DirectoryURL(domain.ACMECustom, "")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestIssuer_buypass_isPermanent(t *testing.T) {
	req := &domain.CertRequest{ProviderKind: domain.ProviderKindACME, ACMEProvider: "buypass", Domains: []string{"x.com"}}
	_, err := newTestIssuer(&recorder{}).Renew(t.Context(), req)
	if reflect.TypeOf(err) != reflect.TypeOf(jobs.Permanent(err)) || !strings.Contains(err.Error(), "buypass no longer issues") {
		t.Fatalf("got %v", err)
	}
}
