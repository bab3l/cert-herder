package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

// AzureKeyVaultSink stores a JSON payload with PEM fields in Azure Key Vault secrets.
type AzureKeyVaultSink struct {
	Client  KeyVaultSecretsAPI
	Prefix  string
	PFXPass string
}

var _ port.CertificateSink = (*AzureKeyVaultSink)(nil)

func (s *AzureKeyVaultSink) Name() string { return "azure_key_vault" }

func (s *AzureKeyVaultSink) Write(ctx context.Context, requestID uuid.UUID, cert port.StoredCertificate) error {
	if s.Client == nil {
		return fmt.Errorf("azsecrets client required")
	}
	pfx := cert.PFXBase64
	if pfx == "" {
		var err error
		pfx, err = PEMToPFXBase64(cert.CertificatePEM, cert.ChainPEM, cert.PrivateKeyPEM, s.PFXPass)
		if err != nil {
			return err
		}
	}
	name := requestID.String()
	if p := strings.Trim(s.Prefix, "-"); p != "" {
		name = fmt.Sprintf("%s-%s", p, requestID.String())
	}
	payload := fmt.Sprintf(`{"certificate_pem":%q,"chain_pem":%q,"private_key_pem":%q,"pfx_base64":%q}`,
		string(cert.CertificatePEM), string(cert.ChainPEM), string(cert.PrivateKeyPEM), pfx)
	_, err := s.Client.SetSecret(ctx, name, azsecrets.SetSecretParameters{
		Value: to.Ptr(payload),
	}, nil)
	return err
}
