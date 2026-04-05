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
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	vaultapi "github.com/hashicorp/vault/api"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestIntegration_VaultSink_WriteKVv2(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:8200")

	addr := os.Getenv("VAULT_ADDR")
	if addr == "" {
		addr = "http://127.0.0.1:8200"
	}
	token := os.Getenv("VAULT_TOKEN")
	if token == "" {
		token = "integration"
	}
	cfg := vaultapi.DefaultConfig()
	cfg.Address = addr
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken(token)

	ctx := context.Background()
	mount := "kvint_" + uuid.NewString()[:8]
	var mounted bool
	t.Cleanup(func() {
		if !mounted {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := client.Sys().UnmountWithContext(cctx, mount); err != nil {
			t.Errorf("cleanup Vault unmount %q: %v", mount, err)
		}
	})
	_, err = client.Logical().WriteWithContext(ctx, "sys/mounts/"+mount, map[string]interface{}{
		"type":        "kv",
		"options":     map[string]string{"version": "2"},
		"description": "integration kv v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	mounted = true

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vault-int.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"vault-int.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	sink := NewVaultSink(client, mount, "certs", "pfx-integration")
	id := uuid.New()
	cert := port.StoredCertificate{
		CertificatePEM: certPEM,
		ChainPEM:       nil,
		PrivateKeyPEM:  keyPEM,
	}
	if err := sink.Write(ctx, id, cert); err != nil {
		t.Fatal(err)
	}
	// Read back KV v2 (path: mount/data/root/id).
	readPath := mount + "/data/certs/" + id.String()
	sec, err := client.Logical().ReadWithContext(ctx, readPath)
	if err != nil {
		t.Fatal(err)
	}
	if sec == nil || sec.Data == nil {
		t.Fatal("expected secret data")
	}
	data, _ := sec.Data["data"].(map[string]interface{})
	if data == nil {
		t.Fatalf("unexpected vault response shape: %#v", sec.Data)
	}
	if got, _ := data["certificate"].(string); got != string(certPEM) {
		t.Fatalf("certificate round-trip: len(want)=%d len(got)=%d", len(certPEM), len(got))
	}
}
