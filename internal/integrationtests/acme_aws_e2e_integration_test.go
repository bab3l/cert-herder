//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
)

const acmSinkRequestTagKey = "cert-herder-request-id"

type awsSecretsJSONPayload struct {
	CertificatePEM string `json:"certificate_pem"`
	ChainPEM       string `json:"chain_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	PFXBase64      string `json:"pfx_base64"`
}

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

func newLocalstackACMClient(ctx context.Context, t *testing.T) *acm.Client {
	t.Helper()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	return acm.NewFromConfig(cfg, func(o *acm.Options) {
		o.BaseEndpoint = aws.String("http://127.0.0.1:4566")
	})
}

func awsSecretIDForRequest(prefix string, requestID uuid.UUID) string {
	return strings.Trim(prefix, "/") + "/" + requestID.String()
}

func findACMCertificateARNByRequestTag(ctx context.Context, client *acm.Client, requestID uuid.UUID) (string, error) {
	var token *string
	for {
		out, err := client.ListCertificates(ctx, &acm.ListCertificatesInput{
			MaxItems:  aws.Int32(50),
			NextToken: token,
		})
		if err != nil {
			return "", err
		}
		for _, sum := range out.CertificateSummaryList {
			arn := sum.CertificateArn
			if arn == nil {
				continue
			}
			tagsOut, err := client.ListTagsForCertificate(ctx, &acm.ListTagsForCertificateInput{
				CertificateArn: arn,
			})
			if err != nil {
				continue
			}
			for _, tag := range tagsOut.Tags {
				if aws.ToString(tag.Key) == acmSinkRequestTagKey && aws.ToString(tag.Value) == requestID.String() {
					return aws.ToString(arn), nil
				}
			}
		}
		if out.NextToken == nil || aws.ToString(out.NextToken) == "" {
			break
		}
		token = out.NextToken
	}
	return "", fmt.Errorf("ACM cert with tag %s=%s not found", acmSinkRequestTagKey, requestID)
}

// TestIntegration_ACMEService_LEStaging_DNS01_Postgres_AWSSecretsManager is the same LE staging + Route53 + Postgres
// path as the Vault E2E, but stores the issued material in AWS Secrets Manager (LocalStack on :4566).
//
// Requires: integration compose (Postgres, LocalStack with secretsmanager), CERT_HERDER_INTEGRATION=1, LE domain + R53 zone,
// real AWS for Route53 (CERT_HERDER_INTEGRATION_ROUTE53_LOCALSTACK unset).
func TestIntegration_ACMEService_LEStaging_DNS01_Postgres_AWSSecretsManager(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvLetsEncryptDomain)
	skipIfRoute53Localstack(t)
	RequireTCP(t, "tcp", "127.0.0.1:4566")

	domainName := strings.TrimSpace(os.Getenv(EnvLetsEncryptDomain))
	if domainName == "" {
		t.Fatal("empty domain")
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	st := openPostgresIntegrationDB(t, ctx)
	smClient := newLocalstackSecretsManagerClient(ctx, t)
	prefix := "cert-herder-e2e-le-sm/" + uuid.NewString()[:8]
	const pfxPass = "e2e-aws-sm-pfx"
	sink := &storage.AWSSecretsSink{
		Client:  smClient,
		Prefix:  prefix,
		PFXPass: pfxPass,
	}

	var secretFullName string
	t.Cleanup(func() {
		if secretFullName == "" {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer ccancel()
		_, err := smClient.DeleteSecret(cctx, &secretsmanager.DeleteSecretInput{
			SecretId:                   aws.String(secretFullName),
			ForceDeleteWithoutRecovery: aws.Bool(true),
		})
		if err != nil {
			t.Errorf("cleanup DeleteSecret %q: %v", secretFullName, err)
		}
	})

	runACMEDNS01E2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMELetsEncryptStaging,
		Domains:           []string{domainName},
		RequestName:       "e2e-le-staging-aws-sm",
		ContactHintDomain: domainName,
		AssertIssuer:      assertLEStagingIssuer,
		UserAgentSuffix:   "le-staging-aws-sm",
	}, st, func(t *testing.T, ctx context.Context, reqID uuid.UUID, iss *domain.CertificateVersion, leaf *x509.Certificate, verify []string) {
		if err := sink.Write(ctx, reqID, port.StoredCertificate{CertificatePEM: iss.LeafPEM, ChainPEM: iss.ChainPEM, PrivateKeyPEM: iss.PrivateKeyPEM}); err != nil {
			t.Fatal(err)
		}
		secretFullName = awsSecretIDForRequest(prefix, reqID)
		out, err := smClient.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
			SecretId: aws.String(secretFullName),
		})
		if err != nil {
			t.Fatal(err)
		}
		var payload awsSecretsJSONPayload
		if err := json.Unmarshal([]byte(aws.ToString(out.SecretString)), &payload); err != nil {
			t.Fatalf("secret JSON: %v", err)
		}
		if payload.CertificatePEM != string(iss.LeafPEM) {
			t.Error("Secrets Manager certificate_pem does not match database issuance leaf PEM")
		}
		if payload.ChainPEM != string(iss.ChainPEM) {
			t.Error("Secrets Manager chain_pem does not match database issuance chain PEM")
		}
		if payload.PrivateKeyPEM != string(iss.PrivateKeyPEM) {
			t.Error("Secrets Manager private_key_pem does not match database issuance key PEM")
		}
		if payload.PFXBase64 == "" {
			t.Fatal("expected non-empty pfx_base64 in secret")
		}
		pfxBytes, err := base64.StdEncoding.DecodeString(payload.PFXBase64)
		if err != nil {
			t.Fatal(err)
		}
		privIface, leafPFX, caCerts, err := pkcs12.DecodeChain(pfxBytes, pfxPass)
		if err != nil {
			t.Fatalf("decode PFX: %v", err)
		}
		if leafPFX == nil {
			t.Fatal("PFX decode returned nil leaf certificate")
		}
		for _, hn := range verify {
			if err := leafPFX.VerifyHostname(hn); err != nil {
				t.Fatalf("PFX VerifyHostname %q: %v", hn, err)
			}
		}
		if privIface == nil {
			t.Fatal("PFX decode returned nil private key")
		}
		_ = caCerts
		if leafPFX.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
			t.Fatalf("PFX leaf serial %v != DB leaf serial %v", leafPFX.SerialNumber, leaf.SerialNumber)
		}
	})
}

// TestIntegration_ACMEService_LEStaging_DNS01_Postgres_AWSACM imports the issued certificate into ACM (LocalStack :4566)
// after the same LE staging DNS-01 issuance as the Vault E2E.
//
// Requires: same as TestIntegration_ACMEService_LEStaging_DNS01_Postgres_AWSSecretsManager but LocalStack must expose acm.
func TestIntegration_ACMEService_LEStaging_DNS01_Postgres_AWSACM(t *testing.T) {
	SkipUnlessEnabled(t)
	SkipUnlessEnv(t, EnvLetsEncryptDomain)
	skipIfRoute53Localstack(t)
	RequireTCP(t, "tcp", "127.0.0.1:4566")

	domainName := strings.TrimSpace(os.Getenv(EnvLetsEncryptDomain))
	if domainName == "" {
		t.Fatal("empty domain")
	}
	zoneID := requireRoute53Zone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()

	st := openPostgresIntegrationDB(t, ctx)
	acmClient := newLocalstackACMClient(ctx, t)
	sink := &storage.AWSACMSink{Client: acmClient}

	var certARN string
	t.Cleanup(func() {
		if certARN == "" {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer ccancel()
		_, err := acmClient.DeleteCertificate(cctx, &acm.DeleteCertificateInput{
			CertificateArn: aws.String(certARN),
		})
		if err != nil {
			t.Errorf("cleanup DeleteCertificate %q: %v", certARN, err)
		}
	})

	runACMEDNS01E2E(t, ctx, zoneID, acmeDNSVaultOpts{
		Provider:          domain.ACMELetsEncryptStaging,
		Domains:           []string{domainName},
		RequestName:       "e2e-le-staging-acm",
		ContactHintDomain: domainName,
		AssertIssuer:      assertLEStagingIssuer,
		UserAgentSuffix:   "le-staging-acm",
	}, st, func(t *testing.T, ctx context.Context, reqID uuid.UUID, iss *domain.CertificateVersion, leaf *x509.Certificate, verify []string) {
		if err := sink.Write(ctx, reqID, port.StoredCertificate{CertificatePEM: iss.LeafPEM, ChainPEM: iss.ChainPEM, PrivateKeyPEM: iss.PrivateKeyPEM}); err != nil {
			t.Fatal(err)
		}
		arn, err := findACMCertificateARNByRequestTag(ctx, acmClient, reqID)
		if err != nil {
			t.Fatal(err)
		}
		certARN = arn

		got, err := acmClient.GetCertificate(ctx, &acm.GetCertificateInput{
			CertificateArn: aws.String(arn),
		})
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode([]byte(aws.ToString(got.Certificate)))
		if block == nil {
			t.Fatal("decode certificate PEM from ACM")
		}
		acmLeaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if acmLeaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
			t.Fatalf("ACM leaf serial %v != DB leaf serial %v", acmLeaf.SerialNumber, leaf.SerialNumber)
		}
		for _, hn := range verify {
			if err := acmLeaf.VerifyHostname(hn); err != nil {
				t.Fatalf("ACM leaf VerifyHostname %q: %v", hn, err)
			}
		}
		if strings.TrimSpace(aws.ToString(got.Certificate)) != strings.TrimSpace(string(iss.LeafPEM)) {
			t.Error("ACM GetCertificate leaf PEM does not match database issuance leaf PEM")
		}
	})
}
