package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/version"
)

// EABCredentials holds External Account Binding material for a specific ACME directory URL.
type EABCredentials struct {
	Kid           string `json:"kid"`
	HMACKeyBase64 string `json:"hmac"`
}

// ACMEConfig holds optional ACME automation settings (issuance, renewal).
type ACMEConfig struct {
	ContactEmail        string
	RenewalPollInterval time.Duration
	RenewalStaleAfter   time.Duration
	UserAgent           string
	EABByDirectory      map[string]EABCredentials
}

const minStaleAfter = 10 * time.Minute

func loadACMEConfig() (ACMEConfig, error) {
	raw := strings.TrimSpace(os.Getenv("CERT_HERDER_ACME_EAB_JSON"))
	var eab map[string]EABCredentials
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &eab); err != nil {
			return ACMEConfig{}, fmt.Errorf("CERT_HERDER_ACME_EAB_JSON: %w", err)
		}
	}
	poll := getenvDuration("CERT_HERDER_RENEWAL_POLL_INTERVAL", 5*time.Minute)
	stale := getenvDuration("CERT_HERDER_RENEWAL_STALE_AFTER", 30*time.Minute)
	if stale < minStaleAfter {
		return ACMEConfig{}, fmt.Errorf("CERT_HERDER_RENEWAL_STALE_AFTER must be at least %s, or work in progress would count as abandoned", minStaleAfter)
	}
	ua := strings.TrimSpace(os.Getenv("CERT_HERDER_ACME_USER_AGENT"))
	if ua == "" {
		ua = "cert-herder/" + version.Version
	}
	return ACMEConfig{
		ContactEmail:        strings.TrimSpace(os.Getenv("CERT_HERDER_ACME_CONTACT_EMAIL")),
		RenewalPollInterval: poll,
		RenewalStaleAfter:   stale,
		UserAgent:           ua,
		EABByDirectory:      eab,
	}, nil
}

func getenvDuration(k string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}
