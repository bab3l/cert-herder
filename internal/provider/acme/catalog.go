package acme

import (
	"context"
	"errors"
	"fmt"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

// Built-in ACME directory URLs (RFC 8555). Confirm DigiCert and others in your CA contract;
// some CAs issue account-specific directory URLs or require EAB.
const (
	URLLetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	URLLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	URLZeroSSL            = "https://acme.zerossl.com/v2/DV90"
	URLGoogleTrust        = "https://dv.acme-v02.api.pki.goog/directory"
	URLGoogleTrustTest    = "https://dv.acme-v02.test-api.pki.goog/directory"
	URLSectigoDV          = "https://acme.sectigo.com/v2/DV"
	URLSSLcomDV_RSA       = "https://acme.ssl.com/sslcom-dv-rsa"
	// DigiCert ACME is often account-specific; this is a common entry pattern—override with custom URL.
	URLDigiCert = "https://acme.digicert.com/v2/acme/directory"
)

// DirectoryURL resolves a named provider to its ACME directory URL.
func DirectoryURL(name domain.ACMEProviderName, custom string) (string, error) {
	if name == domain.ACMECustom {
		if custom == "" {
			return "", fmt.Errorf("custom ACME directory URL is required")
		}
		return custom, nil
	}
	switch name {
	case domain.ACMELetsEncrypt:
		return URLLetsEncrypt, nil
	case domain.ACMELetsEncryptStaging:
		return URLLetsEncryptStaging, nil
	case domain.ACMEZeroSSL:
		return URLZeroSSL, nil
	case domain.ACMEGoogleTrust:
		return URLGoogleTrust, nil
	case domain.ACMEGoogleTrustTest:
		return URLGoogleTrustTest, nil
	case domain.ACMESectigoDV:
		return URLSectigoDV, nil
	case domain.ACMESSLcomDV_RSA:
		return URLSSLcomDV_RSA, nil
	case domain.ACMEDigiCert:
		return URLDigiCert, nil
	case "buypass": // offered until 2026; stored requests may still name it
		return "", errors.New("ACME provider buypass no longer issues certificates; choose another provider for this request")
	default:
		return "", fmt.Errorf("unknown ACME provider %q", name)
	}
}

// Configured returns the directory URLs of a tenant's ACME issuers, which only administrators can choose.
func Configured(ctx context.Context, store port.InventoryRepository) (map[string]bool, error) {
	issuers, err := store.ListIssuers(ctx)
	if err != nil {
		return nil, err
	}
	urls := map[string]bool{}
	for _, i := range issuers {
		if i.Type != domain.IssuerACME {
			continue
		}
		if c, err := i.ACMEConfig(); err == nil {
			urls[c.DirectoryURL] = true
		}
	}
	return urls, nil
}
