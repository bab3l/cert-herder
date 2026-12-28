package domain

import (
	"encoding/json"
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
	Revision  int64 // see Certificate.Revision
}

// VaultKVConfig is the configuration of a [DestinationVaultKV] destination.
type VaultKVConfig struct {
	Address   string `json:"address"`
	Namespace string `json:"namespace,omitempty"`
	Mount     string `json:"mount"`
	// PathTemplate is the path below the mount; see storage.ExpandPath.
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

// ValidateVaultKV checks a Vault destination against its decoded configuration, except for the path
// template, and stores it in Config.
func (d *Destination) ValidateVaultKV(c VaultKVConfig, dev bool) error {
	if d.Type != DestinationVaultKV {
		return invalidf("type must be vault_kv")
	}
	if err := CheckObjectName(d.Name); err != nil {
		return err
	}
	if err := checkVault(vaultSettings{c.Address, c.Namespace, c.Mount, c.CAPEM, c.Auth}, d.Secrets, dev); err != nil {
		return err
	}
	return setConfig(&d.Config, c)
}

// vaultSettings are what destinations and issuers in Vault have in common.
type vaultSettings struct {
	address, namespace, mount, caPEM string
	auth                             VaultAuth
}

func checkVault(c vaultSettings, secrets Secrets, dev bool) error {
	if err := checkURL("address", c.address, dev); err != nil {
		return err
	}
	if c.namespace != "" {
		if err := checkPath("namespace", c.namespace); err != nil {
			return err
		}
	}
	if err := checkPath("mount", c.mount); err != nil {
		return err
	}
	if c.caPEM != "" {
		if err := checkCAs("ca_pem", c.caPEM); err != nil {
			return err
		}
	}
	secret := SecretVaultToken
	switch c.auth.Method {
	case "token":
		if c.auth.Mount != "" || c.auth.RoleID != "" {
			return invalidf("auth.mount and auth.role_id are only for approle")
		}
	case "approle":
		secret = SecretVaultSecretID
		if err := checkLabel("auth.role_id", c.auth.RoleID); err != nil {
			return err
		}
		if c.auth.Mount != "" {
			if err := checkPath("auth.mount", c.auth.Mount); err != nil {
				return err
			}
		}
	default:
		return invalidf("auth.method must be approle or token")
	}
	if err := checkSecrets(secrets, secret); err != nil {
		return err
	}
	if secrets[secret] == "" {
		return invalidf("the secret %s is required", secret)
	}
	return nil
}

// DeliveryState is the state of a certificate version at a destination.
type DeliveryState string

const (
	// DeliveryPending means not there yet. After an attempt that will be repeated, LastError says why.
	DeliveryPending   DeliveryState = "pending"
	DeliveryDelivered DeliveryState = "delivered"
	// DeliveryFailed means that trying again is pointless until something changes.
	DeliveryFailed DeliveryState = "failed"
	// DeliveryDrifted means the destination no longer holds what was delivered.
	DeliveryDrifted DeliveryState = "drifted"
	// DeliverySuperseded means a newer version took its place, before or after it was delivered.
	DeliverySuperseded DeliveryState = "superseded"
)

// Delivery tracks one certificate version at one destination.
type Delivery struct {
	ID            uuid.UUID
	VersionID     uuid.UUID
	DestinationID uuid.UUID
	State         DeliveryState
	Revision      string // the destination's own version of the entry
	// LastError on a delivered version says that someone else had changed it, and it was written again.
	LastError string
	// Path is where the version was last sent, and DestinationRevision the destination's revision then.
	// If either has changed since, a delivery that failed may work now.
	Path                string
	DestinationRevision int64
	// CheckedAt is when the destination was last asked what it holds.
	CheckedAt   *time.Time
	DeliveredAt *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Applies reports whether d describes the current version at t as both are now configured.
func (d *Delivery) Applies(t DeliveryTarget) bool {
	return d != nil && d.State != DeliverySuperseded && d.Path == t.Path && d.DestinationRevision == t.DestinationRevision
}

// DeliveryTarget is a place where a certificate should be, with the work waiting for it.
type DeliveryTarget struct {
	DestinationID       uuid.UUID
	Path                string
	DestinationRevision int64
	// NextAttemptAt is when a waiting job runs, and JobError why it has not succeeded yet.
	NextAttemptAt *time.Time
	JobError      string
	// LoginRetryAt is set while the destination refuses our login, and LoginError says why.
	LoginRetryAt *time.Time
	LoginError   string
}

// DeliverySummary is the state of one certificate's current version at one destination.
type DeliverySummary struct {
	CertificateID uuid.UUID
	State         DeliveryState
}

// DueDelivery is work found by the reconciler.
type DueDelivery struct {
	TenantID      TenantID
	CertificateID uuid.UUID
	DestinationID uuid.UUID
	// Check means that the version was delivered and only needs to be looked at.
	Check bool
}

// DeliveryCount is the number of places where certificates should be, by state.
type DeliveryCount struct {
	State DeliveryState
	// Retrying means that at least one attempt has failed.
	Retrying bool
	Total    int64
}

// LoginTimeLimit is how long a login can take. An attempt that has no result by then gets none.
const LoginTimeLimit = time.Minute

// LoginAttempt is a login to a role of a destination's server that was refused, or has not ended yet.
type LoginAttempt struct {
	ID uuid.UUID
	// Role identifies the server and the role there.
	Role          uuid.UUID
	DestinationID uuid.UUID
	// Credential stands for what was used to log in, without revealing it. It has one part, separated by
	// commas, for each destination that used it, which says at which revision.
	Credential string
	At         time.Time
	// Refusal is empty while the result is unknown, which it can remain.
	Refusal string
	// Forgiven means that a later login to the role worked, after which the server counts from zero.
	Forgiven bool
}

// Unanswered reports whether the attempt will have no result any more. The server may have refused it.
func (a *LoginAttempt) Unanswered(now time.Time) bool {
	return a.Refusal == "" && now.Sub(a.At) >= LoginTimeLimit
}
