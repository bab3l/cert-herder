package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Consumer is an application, agent, host or team that owns certificates, limited to the names,
// profiles and issuers listed.
type Consumer struct {
	ID           uuid.UUID
	Name         string
	NamePatterns []string
	ProfileIDs   []uuid.UUID
	IssuerIDs    []uuid.UUID
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Revision     int64 // see Certificate.Revision
}

// Validate normalizes the consumer and checks it.
func (c *Consumer) Validate() error {
	if len(c.ProfileIDs) > maxItems || len(c.IssuerIDs) > maxItems {
		return invalidf("at most %d profiles and issuers are allowed", maxItems)
	}
	var err error
	if c.NamePatterns, err = normalizePatterns(c.NamePatterns); err != nil {
		return err
	}
	return CheckObjectName(c.Name)
}

// Usage says what a certificate is for.
type Usage string

const (
	UsageServer Usage = "server"
	UsageClient Usage = "client"
	UsageBoth   Usage = "both"
)

// Profile is a reusable set of rules for issuing certificates.
type Profile struct {
	ID    uuid.UUID
	Name  string
	Usage Usage
	// KeyType is one that crypto.GenerateCSR accepts.
	KeyType string
	// LifetimeSeconds and RenewalLeadSeconds are nil to leave the choice to the issuer and the server.
	LifetimeSeconds    *int
	RenewalLeadSeconds *int
	// ReuseKey keeps the private key at renewal, for systems that pin it.
	ReuseKey     bool
	NamePatterns []string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Revision     int64 // see Certificate.Revision
}

const minProfileLifetime = 60 * 60 // seconds

// Validate normalizes the profile and checks it.
func (p *Profile) Validate() error {
	switch p.Usage {
	case UsageServer, UsageClient, UsageBoth:
	default:
		return invalidf("usage must be server, client or both")
	}
	switch p.KeyType {
	case "ec256", "ec384", "rsa2048":
	default:
		return invalidf("key_type must be ec256, ec384 or rsa2048")
	}
	if err := checkSeconds("lifetime_seconds", p.LifetimeSeconds); err != nil {
		return err
	}
	// Shorter certificates could expire before they are renewed. Older profiles with less still load.
	if p.LifetimeSeconds != nil && *p.LifetimeSeconds < minProfileLifetime {
		return invalidf("lifetime_seconds must be at least %d, which is one hour", minProfileLifetime)
	}
	if err := checkSeconds("renewal_lead_seconds", p.RenewalLeadSeconds); err != nil {
		return err
	}
	if p.LifetimeSeconds != nil && p.RenewalLeadSeconds != nil && *p.RenewalLeadSeconds >= *p.LifetimeSeconds {
		return invalidf("renewal_lead_seconds must be shorter than lifetime_seconds")
	}
	var err error
	if p.NamePatterns, err = normalizePatterns(p.NamePatterns); err != nil {
		return err
	}
	return CheckObjectName(p.Name)
}

// IssuerType is a kind of CA.
type IssuerType string

const (
	IssuerACME     IssuerType = "acme"
	IssuerBuiltin  IssuerType = "builtin"
	IssuerVaultPKI IssuerType = "vault_pki"
)

// ProviderKind returns that of certificates from issuers of this type.
func (t IssuerType) ProviderKind() ProviderKind {
	if t == IssuerACME {
		return ProviderKindACME
	}
	return ProviderKindInternal
}

// SecretEABHMAC is the issuer secret that proves ownership of the CA account named by eab_key_id.
const SecretEABHMAC = "eab_hmac" // #nosec G101 -- a name, not a credential

// Issuer is a configured CA. The form of Config depends on Type.
type Issuer struct {
	ID        uuid.UUID
	Name      string
	Type      IssuerType
	Config    json.RawMessage
	Secrets   Secrets
	CreatedAt time.Time
	UpdatedAt time.Time
	Revision  int64 // see Certificate.Revision
}

// ACMEIssuerConfig is the configuration of an [IssuerACME] issuer.
type ACMEIssuerConfig struct {
	DirectoryURL string `json:"directory_url"`
	ContactEmail string `json:"contact_email,omitempty"`
	EABKeyID     string `json:"eab_key_id,omitempty"`
}

// ValidateACME checks an ACME issuer against its decoded configuration, and stores it in Config.
func (i *Issuer) ValidateACME(c ACMEIssuerConfig, dev bool) error {
	if i.Type != IssuerACME {
		return invalidf("type must be acme")
	}
	if err := CheckObjectName(i.Name); err != nil {
		return err
	}
	if err := checkURL("directory_url", c.DirectoryURL, dev); err != nil {
		return err
	}
	if c.ContactEmail != "" {
		if err := checkEmail("contact_email", c.ContactEmail); err != nil {
			return err
		}
	}
	if err := checkSecrets(i.Secrets, SecretEABHMAC); err != nil {
		return err
	}
	if (c.EABKeyID == "") != (i.Secrets[SecretEABHMAC] == "") {
		return invalidf("eab_key_id and the secret %s must be set together", SecretEABHMAC)
	}
	if c.EABKeyID != "" {
		if err := checkLabel("eab_key_id", c.EABKeyID); err != nil {
			return err
		}
	}
	return setConfig(&i.Config, c)
}

// ACMEConfig returns the configuration of an ACME issuer.
func (i *Issuer) ACMEConfig() (ACMEIssuerConfig, error) {
	var c ACMEIssuerConfig
	if err := json.Unmarshal(i.Config, &c); err != nil {
		return c, fmt.Errorf("configuration of issuer %s: %w", i.Name, err)
	}
	return c, nil
}

func setConfig(dst *json.RawMessage, c any) error {
	b, err := json.Marshal(c)
	*dst = b
	return err
}

// ZoneRoute53 is the only DNS provider so far.
const ZoneRoute53 = "route53"

// DNSZone is a zone in which DNS-01 records may be created. Access comes from the service's own AWS
// identity, or from RoleARN when set; no AWS secret is stored.
type DNSZone struct {
	ID           uuid.UUID
	Provider     string
	Domain       string
	HostedZoneID string
	Region       string
	RoleARN      string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Revision     int64 // see Certificate.Revision
}

// Validate normalizes the zone and checks it.
func (z *DNSZone) Validate() error {
	z.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Domain), "."))
	z.HostedZoneID = strings.TrimPrefix(strings.TrimSpace(z.HostedZoneID), "/hostedzone/")
	switch {
	case z.Provider != ZoneRoute53:
		return invalidf("provider must be route53")
	case len(z.Domain) > 253 || !hostName.MatchString(z.Domain) || strings.HasPrefix(z.Domain, "*"):
		return invalidf("domain is not a domain name")
	case !hostedZone.MatchString(z.HostedZoneID):
		return invalidf("hosted_zone_id is invalid")
	case z.Region != "" && !awsRegion.MatchString(z.Region):
		return invalidf("region is invalid")
	case z.RoleARN != "" && !awsRole.MatchString(z.RoleARN):
		return invalidf("role_arn is not the ARN of an IAM role")
	}
	return nil
}
