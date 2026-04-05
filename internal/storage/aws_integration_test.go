//go:build integration

package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/port"
)

func newLocalstackSecretsManagerClient(ctx context.Context, t *testing.T) *secretsmanager.Client {
	t.Helper()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	return secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		o.BaseEndpoint = aws.String("http://127.0.0.1:4566")
	})
}

func storedCertRSA(t *testing.T, cn string) port.StoredCertificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{cn},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return port.StoredCertificate{
		CertificatePEM: certPEM,
		ChainPEM:       nil,
		PrivateKeyPEM:  keyPEM,
	}
}

type secretsPayload struct {
	CertificatePEM string `json:"certificate_pem"`
	ChainPEM       string `json:"chain_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	PFXBase64      string `json:"pfx_base64"`
}

func getSecretJSON(ctx context.Context, t *testing.T, client *secretsmanager.Client, secretID string) secretsPayload {
	t.Helper()
	out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(secretID)})
	if err != nil {
		t.Fatal(err)
	}
	var p secretsPayload
	if err := json.Unmarshal([]byte(aws.ToString(out.SecretString)), &p); err != nil {
		t.Fatalf("secret JSON: %v", err)
	}
	return p
}

// TestIntegration_AWSSecretsSink_Write_CreateSecret exercises CreateSecret (new secret) against LocalStack.
func TestIntegration_AWSSecretsSink_Write_CreateSecret(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	client := newLocalstackSecretsManagerClient(ctx, t)

	sink := &AWSSecretsSink{
		Client:  client,
		Prefix:  "cert-herder-int",
		PFXPass: "test-pfx-pass",
	}
	id := uuid.New()
	secretID := trimPrefixSlash(sink.Prefix) + "/" + id.String()
	var wrote bool
	t.Cleanup(func() {
		if !wrote {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		_, err := client.DeleteSecret(cctx, &secretsmanager.DeleteSecretInput{
			SecretId:                   aws.String(secretID),
			ForceDeleteWithoutRecovery: aws.Bool(true),
		})
		if err != nil {
			t.Errorf("cleanup DeleteSecret %q: %v", secretID, err)
		}
	})

	cert := storedCertRSA(t, "aws-sm-create.int.example")
	if err := sink.Write(ctx, id, cert); err != nil {
		t.Fatal(err)
	}
	wrote = true

	got := getSecretJSON(ctx, t, client, secretID)
	if got.CertificatePEM != string(cert.CertificatePEM) {
		t.Fatal("certificate_pem round-trip mismatch")
	}
	if got.PrivateKeyPEM != string(cert.PrivateKeyPEM) {
		t.Fatal("private_key_pem round-trip mismatch")
	}
	if got.PFXBase64 == "" {
		t.Fatal("expected non-empty pfx_base64")
	}
}

// TestIntegration_AWSSecretsSink_Write_PutSecretValueWhenExists exercises the PutSecretValue path when CreateSecret fails because the secret already exists.
func TestIntegration_AWSSecretsSink_Write_PutSecretValueWhenExists(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	client := newLocalstackSecretsManagerClient(ctx, t)

	sink := &AWSSecretsSink{
		Client:  client,
		Prefix:  "/cert-herder-int-update/",
		PFXPass: "rotate-pass",
	}
	id := uuid.New()
	secretID := trimPrefixSlash(sink.Prefix) + "/" + id.String()
	var wrote bool
	t.Cleanup(func() {
		if !wrote {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		_, err := client.DeleteSecret(cctx, &secretsmanager.DeleteSecretInput{
			SecretId:                   aws.String(secretID),
			ForceDeleteWithoutRecovery: aws.Bool(true),
		})
		if err != nil {
			t.Errorf("cleanup DeleteSecret %q: %v", secretID, err)
		}
	})

	first := storedCertRSA(t, "aws-sm-v1.int.example")
	if err := sink.Write(ctx, id, first); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	wrote = true

	second := storedCertRSA(t, "aws-sm-v2.int.example")
	if err := sink.Write(ctx, id, second); err != nil {
		t.Fatalf("second Write (PutSecretValue path): %v", err)
	}

	got := getSecretJSON(ctx, t, client, secretID)
	block, _ := pem.Decode([]byte(got.CertificatePEM))
	if block == nil {
		t.Fatal("decode certificate PEM from secret")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "aws-sm-v2.int.example" {
		t.Fatalf("after PutSecretValue path, want CN aws-sm-v2.int.example, got %q", leaf.Subject.CommonName)
	}
	if got.CertificatePEM == string(first.CertificatePEM) {
		t.Fatal("secret still has first certificate; PutSecretValue did not update")
	}
}
