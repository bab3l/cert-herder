package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/keystore"
)

// defaultTenant owns all data until tenants are managed objects.
const defaultTenant = "default"

// Labels bind an encrypted value to its column; the row ID is appended.
const (
	labelIssuanceKey    = "issuance-key"
	labelManualCSRKey   = "manual-csr-key"
	labelManualCertKey  = "manual-cert-key"
	labelACMEAccountKey = "acme-account-key"
)

// encryptedColumns lists every column holding private key material.
var encryptedColumns = []struct{ table, idColumn, column, label string }{
	{"cert_request_issuances", "id", "private_key_pem", labelIssuanceKey},
	{"manual_csrs", "request_id", "private_key_pem", labelManualCSRKey},
	{"manual_certs", "request_id", "key_pem", labelManualCertKey},
	{"acme_accounts", "id", "account_key_pem_enc", labelACMEAccountKey},
}

// EnableEncryption makes the store encrypt private keys, creating a data key on first use. It
// also encrypts keys stored before encryption was enabled and returns how many there were.
// Call it before the store is shared between goroutines.
func (s *Store) EnableEncryption(ctx context.Context, master *keystore.MasterKey) (int, error) {
	if err := s.loadSealer(ctx, master); err != nil {
		return 0, err
	}
	return s.encryptExisting(ctx)
}

func (s *Store) loadSealer(ctx context.Context, master *keystore.MasterKey) error {
	id := uuid.NewString()
	wrapped, err := master.NewWrappedDataKey(id)
	if err != nil {
		return err
	}
	// Another replica may be starting too: the first insert wins and everyone reads it back.
	_, err = s.db.ExecContext(ctx, s.db.Rebind(`INSERT INTO data_keys
		(id, tenant_id, version, wrapped_key, master_key_id, created_at) VALUES (?, ?, 1, ?, ?, ?)
		ON CONFLICT (tenant_id, version) DO NOTHING`),
		id, defaultTenant, wrapped, master.ID(), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("create data key: %w", err)
	}
	var masterID string
	err = s.db.QueryRowContext(ctx, s.db.Rebind(
		`SELECT id, wrapped_key, master_key_id FROM data_keys WHERE tenant_id = ? AND version = 1`), defaultTenant).
		Scan(&id, &wrapped, &masterID)
	if err != nil {
		return fmt.Errorf("load data key: %w", err)
	}
	sealer, err := master.NewSealer(id, wrapped)
	if err != nil {
		return fmt.Errorf("%w (expected key ID %s, got %s)", err, masterID, master.ID())
	}
	s.sealer = sealer
	return nil
}

// encryptExisting records completion only after the last step, so an interrupted run is resumed
// at the next start instead of leaving plaintext behind.
func (s *Store) encryptExisting(ctx context.Context) (int, error) {
	total := 0
	for _, c := range encryptedColumns {
		n, err := s.encryptColumn(ctx, c.table, c.idColumn, c.column, c.label)
		if err != nil {
			return total, fmt.Errorf("encrypt %s: %w", c.table, err)
		}
		total += n
	}
	var removed bool
	err := s.db.QueryRowContext(ctx, s.db.Rebind(
		`SELECT plaintext_removed = 1 FROM data_keys WHERE tenant_id = ? AND version = 1`), defaultTenant).Scan(&removed)
	if err != nil || removed {
		return total, err
	}
	if s.dialect == dialectSQLite {
		// Without this the old plaintext stays in free pages of the database file.
		if _, err := s.db.ExecContext(ctx, "VACUUM"); err != nil {
			return total, fmt.Errorf("vacuum: %w", err)
		}
	}
	return total, s.setPlaintextRemoved(ctx, 1)
}

func (s *Store) setPlaintextRemoved(ctx context.Context, v int) error {
	_, err := s.db.ExecContext(ctx, s.db.Rebind(
		`UPDATE data_keys SET plaintext_removed = ? WHERE tenant_id = ? AND version = 1`), v, defaultTenant)
	return err
}

func (s *Store) encryptColumn(ctx context.Context, table, idColumn, column, label string) (int, error) {
	type row struct {
		ID    string `db:"id"`
		Value string `db:"value"`
	}
	var rows []row
	// #nosec G201 -- names come from encryptedColumns
	q := fmt.Sprintf(`SELECT %s AS id, %s AS value FROM %s WHERE %s <> '' AND %s NOT LIKE 'enc:v1:%%'`,
		idColumn, column, table, column, column)
	if err := s.db.SelectContext(ctx, &rows, q); err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if err := s.setPlaintextRemoved(ctx, 0); err != nil {
		return 0, err
	}
	// #nosec G201 -- names come from encryptedColumns
	upd := s.db.Rebind(fmt.Sprintf(`UPDATE %s SET %s = ? WHERE %s = ? AND %s = ?`, table, column, idColumn, column))
	for _, r := range rows {
		sealed, err := s.sealKey([]byte(r.Value), label, r.ID)
		if err != nil {
			return 0, err
		}
		if _, err := s.db.ExecContext(ctx, upd, sealed, r.ID, r.Value); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// sealKey encrypts a private key for storage. Without EnableEncryption it stores plaintext,
// which the service allows only in development mode.
func (s *Store) sealKey(plaintext []byte, label, rowID string) (string, error) {
	if s.sealer == nil || len(plaintext) == 0 {
		return string(plaintext), nil
	}
	return s.sealer.Seal(plaintext, label+":"+rowID)
}

func (s *Store) openKey(stored, label, rowID string) ([]byte, error) {
	if !keystore.IsSealed(stored) {
		if s.sealer != nil && stored != "" {
			slog.Warn("private key is stored in plaintext, probably by an older version still running; restart to encrypt it",
				"kind", label, "id", rowID)
		}
		return []byte(stored), nil
	}
	if s.sealer == nil {
		return nil, errors.New("stored private key is encrypted, but no master key is configured")
	}
	return s.sealer.Open(stored, label+":"+rowID)
}
