package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	vault "github.com/hashicorp/vault/api"

	"github.com/cert-herder/cert-herder/internal/port"
)

// VaultSink writes PEM + base64 PFX into KV v2 (data map under the standard "data" wrapper key).
type VaultSink struct {
	Logical  VaultLogicalWriter
	Mount    string
	RootPath string
	PFXPass  string
	name     string
}

var _ port.CertificateSink = (*VaultSink)(nil)

func NewVaultSink(c *vault.Client, mount, rootPath, pfxPassword string) *VaultSink {
	var logical VaultLogicalWriter
	if c != nil {
		logical = c.Logical()
	}
	return &VaultSink{Logical: logical, Mount: mount, RootPath: rootPath, PFXPass: pfxPassword, name: "vault"}
}

func (v *VaultSink) Name() string { return v.name }

func (v *VaultSink) Write(ctx context.Context, requestID uuid.UUID, cert port.StoredCertificate) error {
	if v.Logical == nil {
		return fmt.Errorf("vault logical client required")
	}
	pfx := cert.PFXBase64
	if pfx == "" {
		var err error
		pfx, err = PEMToPFXBase64(cert.CertificatePEM, cert.ChainPEM, cert.PrivateKeyPEM, v.PFXPass)
		if err != nil {
			return err
		}
	}
	mount := strings.Trim(v.Mount, "/")
	root := strings.Trim(v.RootPath, "/")
	path := fmt.Sprintf("%s/data/%s/%s", mount, root, requestID.String())
	payload := map[string]interface{}{
		"data": map[string]interface{}{
			"certificate":     string(cert.CertificatePEM),
			"chain":           string(cert.ChainPEM),
			"private_key":     string(cert.PrivateKeyPEM),
			"pfx_base64":      pfx,
			"pfx_password":    v.PFXPass,
			"cert_request_id": requestID.String(),
		},
	}
	_, err := v.Logical.WriteWithContext(ctx, path, payload)
	return err
}
