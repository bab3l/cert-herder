package storage

import (
	"context"

	vault "github.com/hashicorp/vault/api"
)

// VaultLogicalWriter is the subset of Vault Logical used by [VaultSink] for KV writes.
type VaultLogicalWriter interface {
	WriteWithContext(ctx context.Context, path string, data map[string]interface{}) (*vault.Secret, error)
}

var _ VaultLogicalWriter = (*vault.Logical)(nil)
