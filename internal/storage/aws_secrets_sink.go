package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

// AWSSecretsSink stores JSON with PEM fields and optional PFX base64.
type AWSSecretsSink struct {
	Client  *secretsmanager.Client
	Prefix  string
	PFXPass string
}

var _ port.CertificateSink = (*AWSSecretsSink)(nil)

func (s *AWSSecretsSink) Name() string { return "aws_secrets_manager" }

func (s *AWSSecretsSink) Write(ctx context.Context, requestID uuid.UUID, cert port.StoredCertificate) error {
	if s.Client == nil {
		return fmt.Errorf("secretsmanager client required")
	}
	pfx := cert.PFXBase64
	if pfx == "" {
		var err error
		pfx, err = PEMToPFXBase64(cert.CertificatePEM, cert.ChainPEM, cert.PrivateKeyPEM, s.PFXPass)
		if err != nil {
			return err
		}
	}
	name := fmt.Sprintf("%s/%s", trimPrefixSlash(s.Prefix), requestID.String())
	payload := fmt.Sprintf(`{"certificate_pem":%q,"chain_pem":%q,"private_key_pem":%q,"pfx_base64":%q}`,
		string(cert.CertificatePEM), string(cert.ChainPEM), string(cert.PrivateKeyPEM), pfx)
	_, err := s.Client.CreateSecret(ctx, &secretsmanager.CreateSecretInput{
		Name:         aws.String(name),
		SecretString: aws.String(payload),
	})
	if err != nil {
		_, uerr := s.Client.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{
			SecretId:     aws.String(name),
			SecretString: aws.String(payload),
		})
		if uerr != nil {
			return fmt.Errorf("create: %w; put: %w", err, uerr)
		}
	}
	return nil
}

func trimPrefixSlash(s string) string {
	return strings.Trim(s, "/")
}
