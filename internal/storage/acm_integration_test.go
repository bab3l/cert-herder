//go:build integration

package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestIntegration_AWSACMSink_ImportCertificate(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4566")

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	client := acm.NewFromConfig(cfg, func(o *acm.Options) {
		o.BaseEndpoint = aws.String("http://127.0.0.1:4566")
	})

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "acm-int.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"acm-int.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	sink := &AWSACMSink{Client: client}
	id := uuid.New()
	stored := port.StoredCertificate{
		CertificatePEM: certPEM,
		ChainPEM:       nil,
		PrivateKeyPEM:  keyPEM,
	}
	var certARN string
	t.Cleanup(func() {
		if certARN == "" {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		_, delErr := client.DeleteCertificate(cctx, &acm.DeleteCertificateInput{
			CertificateArn: aws.String(certARN),
		})
		if delErr != nil {
			t.Errorf("cleanup DeleteCertificate %q: %v", certARN, delErr)
		}
	})
	// Same import path as [AWSACMSink.Write]; we need the ARN for teardown.
	arn, err := sink.importCertificate(ctx, id, stored)
	if err != nil {
		t.Fatal(err)
	}
	if arn == "" {
		t.Fatal("empty certificate ARN")
	}
	certARN = arn
}
