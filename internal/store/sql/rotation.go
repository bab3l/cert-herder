package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/cert-herder/cert-herder/internal/keystore"
)

// masterKey returns the configured master key with the given ID.
func (s *Store) masterKey(id string) (*keystore.MasterKey, error) {
	ids := make([]string, 0, 1+len(s.others))
	for _, k := range append([]*keystore.MasterKey{s.master}, s.others...) {
		if k.ID() == id {
			return k, nil
		}
		ids = append(ids, k.ID())
	}
	return nil, fmt.Errorf("%w: it needs the key with ID %s, and got %s", keystore.ErrWrongMasterKey, id, strings.Join(ids, ", "))
}

func damagedDataKey(id, masterID string) error {
	return fmt.Errorf("data key %s cannot be decrypted, although the master key %s is the right one: the row in data_keys is damaged", id, masterID)
}

// rotateMasterKey wraps every data key with the present master key, or none if one of them cannot be read. The
// data keys themselves stay the same, so replicas that are running are not affected.
func (s *Store) rotateMasterKey(ctx context.Context) error {
	for i, k := range s.others {
		if k.ID() == s.master.ID() || slices.ContainsFunc(s.others[:i], func(o *keystore.MasterKey) bool { return o.ID() == k.ID() }) {
			return fmt.Errorf("the master key with ID %s is configured twice", k.ID())
		}
	}
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var rows []struct {
		ID          string `db:"id"`
		WrappedKey  string `db:"wrapped_key"`
		MasterKeyID string `db:"master_key_id"`
	}
	if err := tx.SelectContext(ctx, &rows, `SELECT id, wrapped_key, master_key_id FROM data_keys`); err != nil {
		return err
	}
	changed := 0
	for _, r := range rows {
		old, err := s.masterKey(r.MasterKeyID)
		if err != nil {
			return err
		}
		wrapped, err := old.Rewrap(r.ID, r.WrappedKey, s.master)
		if err != nil {
			return damagedDataKey(r.ID, r.MasterKeyID)
		}
		if old == s.master {
			continue
		}
		// Resetting plaintext_removed makes encryptExisting clear the former value from the database file too.
		res, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE data_keys SET wrapped_key = ?, master_key_id = ?, plaintext_removed = 0
			WHERE id = ? AND wrapped_key = ?`), wrapped, s.master.ID(), r.ID, r.WrappedKey)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(errors.New("another process is changing the master key; start again"), err)
		}
		changed++
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(s.others) > 0 {
		slog.Info("all data keys are encrypted with CERT_HERDER_MASTER_KEY; once every replica has started with it, "+
			"and no replica with the former setting still runs, CERT_HERDER_OTHER_MASTER_KEYS is no longer needed, except for older backups",
			"master_key_id", s.master.ID(), "changed", changed, "data_keys", len(rows))
	}
	return nil
}
