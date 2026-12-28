package domain

import (
	"encoding/json"
	"fmt"
)

// DefaultVaultPKIMount is where Vault puts a PKI secrets engine unless told otherwise.
const DefaultVaultPKIMount = "pki"

// VaultPKIConfig is the configuration of an [IssuerVaultPKI] issuer. The token or secret ID is in the issuer's
// secrets, as for a Vault destination.
type VaultPKIConfig struct {
	Address   string    `json:"address"`
	Namespace string    `json:"namespace,omitempty"`
	Mount     string    `json:"mount,omitempty"` // empty means "pki"
	Role      string    `json:"role"`
	Auth      VaultAuth `json:"auth"`
	CAPEM     string    `json:"ca_pem,omitempty"`
}

// ValidateVaultPKI checks a Vault PKI issuer against its decoded configuration, and stores it in Config.
func (i *Issuer) ValidateVaultPKI(c VaultPKIConfig, dev bool) error {
	if i.Type != IssuerVaultPKI {
		return invalidf("type must be vault_pki")
	}
	if err := CheckObjectName(i.Name); err != nil {
		return err
	}
	if c.Mount == "" {
		c.Mount = DefaultVaultPKIMount
	}
	if !pathSegment.MatchString(c.Role) || c.Role == "." || c.Role == ".." {
		return invalidf("role must be the name of a role: letters, digits, dots, dashes or underscores")
	}
	if err := checkVault(vaultSettings{c.Address, c.Namespace, c.Mount, c.CAPEM, c.Auth}, i.Secrets, dev); err != nil {
		return err
	}
	return setConfig(&i.Config, c)
}

// VaultPKIConfig returns the configuration of a Vault PKI issuer.
func (i *Issuer) VaultPKIConfig() (VaultPKIConfig, error) {
	var c VaultPKIConfig
	if err := json.Unmarshal(i.Config, &c); err != nil {
		return c, fmt.Errorf("configuration of issuer %s: %w", i.Name, err)
	}
	return c, nil
}
