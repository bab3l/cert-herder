package storage

import (
	"context"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// KeyVaultSecretsAPI is the subset of Azure Key Vault secrets client used by [AzureKeyVaultSink].
type KeyVaultSecretsAPI interface {
	SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error)
}

var _ KeyVaultSecretsAPI = (*azsecrets.Client)(nil)
