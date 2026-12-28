package api

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// applyIssuer copies config and secrets, as sent, to an issuer whose name and type are set, and checks it.
type applyIssuer func(i *domain.Issuer, config json.RawMessage, secrets secretsInput, dev bool) error

// issuerTypes has the types of issuers that the API accepts.
var issuerTypes = map[domain.IssuerType]applyIssuer{
	domain.IssuerACME: issuerConfig((*domain.Issuer).ValidateACME,
		func(old, now domain.ACMEIssuerConfig) bool { return old.DirectoryURL == now.DirectoryURL }),
	domain.IssuerBuiltin: issuerConfig((*domain.Issuer).ValidateBuiltin,
		func(_, _ domain.BuiltinIssuerConfig) bool { return true }),
	domain.IssuerVaultPKI: issuerConfig((*domain.Issuer).ValidateVaultPKI, sameVaultLogin),
}

// sameVaultLogin reports whether a stored token or secret ID still goes to the same place.
func sameVaultLogin(old, now domain.VaultPKIConfig) bool {
	return old.Address == now.Address && old.Namespace == now.Namespace && old.Auth == now.Auth
}

func issuerTypeNames() []string {
	var out []string
	for t := range maps.Keys(issuerTypes) {
		out = append(out, string(t))
	}
	slices.Sort(out)
	return out
}

// issuerConfig makes an applyIssuer for issuers with configuration C. validate checks the issuer and stores the
// configuration in it. Stored secrets are kept only if sameCA says that they still go to the same place.
func issuerConfig[C any](validate func(*domain.Issuer, C, bool) error, sameCA func(old, now C) bool) applyIssuer {
	return func(i *domain.Issuer, config json.RawMessage, secrets secretsInput, dev bool) error {
		var old, now C
		if i.ID != uuid.Nil {
			for _, c := range []*C{&old, &now} {
				if err := json.Unmarshal(i.Config, c); err != nil {
					return err
				}
			}
		}
		// Over the stored configuration, so that fields which are not sent keep their value.
		if len(config) > 0 {
			if err := decodeJSON(bytes.NewReader(config), &now, "config"); err != nil {
				return err
			}
		}
		if i.ID == uuid.Nil || !sameCA(old, now) {
			i.Secrets = nil
		}
		i.Secrets = secrets.merge(i.Secrets)
		return validate(i, now, dev)
	}
}
