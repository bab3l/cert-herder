package domain

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DestinationType is a kind of system that receives certificates.
type DestinationType string

// DestinationVaultKV is a HashiCorp Vault key-value store.
const DestinationVaultKV DestinationType = "vault_kv"

// Names of destination secrets.
const (
	SecretVaultToken    = "token"
	SecretVaultSecretID = "secret_id"
)

// Destination is a place to deliver certificates to. The form of Config depends on Type.
type Destination struct {
	ID        uuid.UUID
	Name      string
	Type      DestinationType
	Config    json.RawMessage
	Secrets   Secrets
	CreatedAt time.Time
	UpdatedAt time.Time
}

// VaultKVConfig is the configuration of a [DestinationVaultKV] destination.
type VaultKVConfig struct {
	Address   string `json:"address"`
	Namespace string `json:"namespace,omitempty"`
	Mount     string `json:"mount"`
	// PathTemplate is the path below the mount, with {consumer} and {name} standing for the names of
	// the consumer and the certificate.
	PathTemplate string    `json:"path_template"`
	Auth         VaultAuth `json:"auth"`
	CAPEM        string    `json:"ca_pem,omitempty"`
}

// VaultAuth says how to log in to Vault. The secret part is in the destination's secrets.
type VaultAuth struct {
	Method string `json:"method"`          // approle or token
	Mount  string `json:"mount,omitempty"` // for approle; empty means "approle"
	RoleID string `json:"role_id,omitempty"`
}

const (
	placeholderConsumer = "{consumer}"
	placeholderName     = "{name}"
)

// ValidateVaultKV checks a Vault destination against its decoded configuration, and stores it in Config.
func (d *Destination) ValidateVaultKV(c VaultKVConfig, dev bool) error {
	if d.Type != DestinationVaultKV {
		return invalidf("type must be vault_kv")
	}
	if err := CheckObjectName(d.Name); err != nil {
		return err
	}
	if err := checkURL("address", c.Address, dev); err != nil {
		return err
	}
	if c.Namespace != "" {
		if err := checkPath("namespace", c.Namespace); err != nil {
			return err
		}
	}
	if err := checkPath("mount", c.Mount); err != nil {
		return err
	}
	if !strings.Contains(c.PathTemplate, placeholderName) {
		return invalidf("path_template must contain %s, so that certificates do not overwrite each other", placeholderName)
	}
	if err := checkPath("path_template", expand(c.PathTemplate, "x", "x")); err != nil {
		return err
	}
	if c.CAPEM != "" {
		if err := checkCAs("ca_pem", c.CAPEM); err != nil {
			return err
		}
	}
	secret := SecretVaultToken
	switch c.Auth.Method {
	case "token":
		if c.Auth.Mount != "" || c.Auth.RoleID != "" {
			return invalidf("auth.mount and auth.role_id are only for approle")
		}
	case "approle":
		secret = SecretVaultSecretID
		if err := checkLabel("auth.role_id", c.Auth.RoleID); err != nil {
			return err
		}
		if c.Auth.Mount != "" {
			if err := checkPath("auth.mount", c.Auth.Mount); err != nil {
				return err
			}
		}
	default:
		return invalidf("auth.method must be approle or token")
	}
	if err := checkSecrets(d.Secrets, secret); err != nil {
		return err
	}
	if d.Secrets[secret] == "" {
		return invalidf("the secret %s is required", secret)
	}
	return setConfig(&d.Config, c)
}

func expand(template, consumer, name string) string {
	return strings.NewReplacer(placeholderConsumer, consumer, placeholderName, name).Replace(template)
}

// Path returns where a certificate goes. consumer is empty if the certificate has none. It rejects
// names that are unsafe in a path, which certificates created by older versions may have.
func (c VaultKVConfig) Path(consumer, name string) (string, error) {
	if err := CheckObjectName(name); err != nil {
		return "", invalidf("certificate %s", err)
	}
	if strings.Contains(c.PathTemplate, placeholderConsumer) {
		if consumer == "" {
			return "", invalidf("path_template needs a consumer, and the certificate has none")
		}
		if err := CheckObjectName(consumer); err != nil {
			return "", invalidf("consumer %s", err)
		}
	}
	return expand(c.PathTemplate, consumer, name), nil
}

// DeliveryState is the state of a certificate version at a destination.
type DeliveryState string

const (
	DeliveryPending   DeliveryState = "pending"
	DeliveryDelivered DeliveryState = "delivered"
	DeliveryFailed    DeliveryState = "failed"
	// DeliveryDrifted means the destination no longer holds what was delivered.
	DeliveryDrifted DeliveryState = "drifted"
)

// Delivery tracks one certificate version at one destination.
type Delivery struct {
	ID            uuid.UUID
	VersionID     uuid.UUID
	DestinationID uuid.UUID
	State         DeliveryState
	Revision      string // the destination's own version of the entry
	LastError     string
	DeliveredAt   *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}
