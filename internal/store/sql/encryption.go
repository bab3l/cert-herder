package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
)

// Labels bind an encrypted value to its column; the row ID is appended. They must never change, or
// existing values can no longer be decrypted.
const (
	labelVersionKey         = "issuance-key" // from the column's original table
	labelManualCSRKey       = "manual-csr-key"
	labelManualCertKey      = "manual-cert-key"
	labelACMEAccountKey     = "acme-account-key"
	labelIssuerSecrets      = "issuer-secrets"
	labelDestinationSecrets = "destination-secrets"
	labelCAKey              = "ca-key"
	labelRequest            = "idempotent-request"
	labelAnswer             = "idempotent-answer"
)

type secretColumn struct{ table, idColumn, column, label string }

// encryptedColumns lists every column holding private keys or other secrets.
var encryptedColumns = []secretColumn{
	{"certificate_versions", "id", "private_key_pem", labelVersionKey},
	{"manual_csrs", "certificate_id", "private_key_pem", labelManualCSRKey},
	{"manual_certs", "certificate_id", "key_pem", labelManualCertKey}, // no longer used, but may hold keys
	{"acme_accounts", "id", "account_key_pem_enc", labelACMEAccountKey},
	{"issuers", "id", "secrets", labelIssuerSecrets},
	{"destinations", "id", "secrets", labelDestinationSecrets},
	{"ca_authorities", "id", "private_key", labelCAKey},
	{"idempotent_requests", "id", "request", labelRequest},
	{"idempotent_requests", "id", "answer", labelAnswer},
}

// orphanedColumns are the same in what migration 007 set aside.
var orphanedColumns = []secretColumn{
	{"orphaned_versions", "id", "private_key_pem", labelVersionKey},
	{"orphaned_manual_csrs", "request_id", "private_key_pem", labelManualCSRKey},
	{"orphaned_manual_certs", "request_id", "key_pem", labelManualCertKey},
}

// EnableEncryption makes the store encrypt private keys, with one data key per tenant that is
// created on first use. It also encrypts keys stored before encryption was enabled and returns how
// many there were. Data keys that one of the other master keys has wrapped are wrapped with master instead.
// Call it before the store is shared between goroutines.
func (s *Store) EnableEncryption(ctx context.Context, master *keystore.MasterKey, others ...*keystore.MasterKey) (int, error) {
	s.master, s.others = master, others
	n := 0
	err := s.exclusive(ctx, func() (err error) {
		if err := s.rotateMasterKey(ctx); err != nil {
			return err
		}
		n, err = s.encryptExisting(ctx)
		return err
	})
	return n, err
}

// sealer returns the tenant's data key, creating it if necessary.
func (s *Store) sealer(ctx context.Context, tenant domain.TenantID) (*keystore.Sealer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sealer := s.sealers[tenant]; sealer != nil {
		return sealer, nil
	}
	id := uuid.NewString()
	wrapped, err := s.master.NewWrappedDataKey(id)
	if err != nil {
		return nil, err
	}
	// Another replica may be doing the same: the first insert wins and everyone reads it back.
	_, err = s.db.ExecContext(ctx, s.db.Rebind(`INSERT INTO data_keys
		(id, tenant_id, version, wrapped_key, master_key_id, created_at) VALUES (?, ?, 1, ?, ?, ?)
		ON CONFLICT (tenant_id, version) DO NOTHING`),
		id, string(tenant), wrapped, s.master.ID(), formatTime(time.Now()))
	if err != nil {
		return nil, fmt.Errorf("create data key: %w", err)
	}
	var masterID string
	err = s.db.QueryRowContext(ctx, s.db.Rebind(
		`SELECT id, wrapped_key, master_key_id FROM data_keys WHERE tenant_id = ? AND version = 1`), string(tenant)).
		Scan(&id, &wrapped, &masterID)
	if err != nil {
		return nil, fmt.Errorf("load data key: %w", err)
	}
	master, err := s.masterKey(masterID)
	if err != nil {
		return nil, err
	}
	sealer, err := master.NewSealer(id, wrapped)
	if err != nil {
		return nil, damagedDataKey(id, masterID)
	}
	s.sealers[tenant] = sealer
	return sealer, nil
}

// encryptExisting records completion only after the last step, so an interrupted run is resumed
// at the next start instead of leaving plaintext behind.
func (s *Store) encryptExisting(ctx context.Context) (int, error) {
	tenants, err := s.ListTenants(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, t := range tenants {
		if _, err := s.sealer(ctx, t.ID); err != nil {
			return total, err
		}
		for _, c := range slices.Concat(encryptedColumns, orphanedColumns) {
			n, err := s.encryptColumn(ctx, t.ID, c.table, c.idColumn, c.column, c.label)
			if err != nil {
				return total, fmt.Errorf("encrypt %s: %w", c.table, err)
			}
			total += n
		}
	}
	var pending int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_keys WHERE plaintext_removed = 0`).Scan(&pending); err != nil || pending == 0 {
		return total, err
	}
	if s.dialect == dialectSQLite {
		// Without this the old plaintext stays in free pages of the database file.
		if _, err := s.db.ExecContext(ctx, "VACUUM"); err != nil {
			slog.Warn("cannot clear former values of keys from the database file; is there enough free disk space? "+
				"The next start tries again", "error", err)
			return total, nil
		}
	}
	_, err = s.db.ExecContext(ctx, `UPDATE data_keys SET plaintext_removed = 1`)
	return total, err
}

func (s *Store) encryptColumn(ctx context.Context, tenant domain.TenantID, table, idColumn, column, label string) (int, error) {
	type row struct {
		ID    string `db:"id"`
		Value string `db:"value"`
	}
	var rows []row
	// #nosec G201 -- names come from the lists above
	q := fmt.Sprintf(`SELECT %s AS id, %s AS value FROM %s WHERE tenant_id = ? AND %s <> '' AND %s NOT LIKE 'enc:v1:%%'`,
		idColumn, column, table, column, column)
	if err := s.db.SelectContext(ctx, &rows, s.db.Rebind(q), string(tenant)); err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if _, err := s.db.ExecContext(ctx, s.db.Rebind(`UPDATE data_keys SET plaintext_removed = 0 WHERE tenant_id = ?`), string(tenant)); err != nil {
		return 0, err
	}
	// #nosec G201 -- names come from the lists above
	upd := s.db.Rebind(fmt.Sprintf(`UPDATE %s SET %s = ? WHERE tenant_id = ? AND %s = ? AND %s = ?`, table, column, idColumn, column))
	for _, r := range rows {
		sealed, err := s.seal(ctx, tenant, []byte(r.Value), label, r.ID)
		if err != nil {
			return 0, err
		}
		if _, err := s.db.ExecContext(ctx, upd, sealed, string(tenant), r.ID, r.Value); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

func (s *Store) seal(ctx context.Context, tenant domain.TenantID, plaintext []byte, label, rowID string) (string, error) {
	if s.master == nil || len(plaintext) == 0 {
		return string(plaintext), nil
	}
	sealer, err := s.sealer(ctx, tenant)
	if err != nil {
		return "", err
	}
	return sealer.Seal(plaintext, label+":"+rowID)
}

// sealKey encrypts a secret for storage. Without EnableEncryption it stores plaintext, which the
// service allows only in development mode. Do not call it in a transaction; see [Store.inTx].
func (t *tenantStore) sealKey(ctx context.Context, plaintext []byte, label, rowID string) (string, error) {
	return t.seal(ctx, t.id, plaintext, label, rowID)
}

func (t *tenantStore) openKey(ctx context.Context, stored, label, rowID string) ([]byte, error) {
	if !keystore.IsSealed(stored) {
		if t.master != nil && stored != "" {
			slog.Warn("secret is stored in plaintext, probably by an older version still running; restart to encrypt it",
				"kind", label, "id", rowID)
		}
		return []byte(stored), nil
	}
	if t.master == nil {
		return nil, errors.New("stored private key is encrypted, but no master key is configured")
	}
	sealer, err := t.sealer(ctx, t.id)
	if err != nil {
		return nil, err
	}
	return sealer.Open(stored, label+":"+rowID)
}
