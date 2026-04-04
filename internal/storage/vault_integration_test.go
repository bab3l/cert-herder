//go:build integration

package storage

import (
	"context"
	"testing"

	"github.com/google/uuid"
	vaultapi "github.com/hashicorp/vault/api"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestIntegration_VaultSink_WriteKVv2(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:8200")

	cfg := vaultapi.DefaultConfig()
	cfg.Address = "http://127.0.0.1:8200"
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken("integration")

	ctx := context.Background()
	mount := "kvint_" + uuid.NewString()[:8]
	_, _ = client.Logical().WriteWithContext(ctx, "sys/mounts/"+mount, map[string]interface{}{
		"type":        "kv",
		"options":     map[string]string{"version": "2"},
		"description": "integration kv v2",
	})

	sink := NewVaultSink(client, mount, "certs", "pfx-integration")
	id := uuid.New()
	cert := port.StoredCertificate{
		CertificatePEM: []byte("-----BEGIN CERTIFICATE-----\nZZ\n-----END CERTIFICATE-----"),
		ChainPEM:       []byte(""),
		PrivateKeyPEM:  []byte("-----BEGIN RSA PRIVATE KEY-----\nWW\n-----END RSA PRIVATE KEY-----"),
	}
	if err := sink.Write(ctx, id, cert); err != nil {
		t.Fatal(err)
	}
}
