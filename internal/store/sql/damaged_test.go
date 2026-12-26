package sqlstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestStore_damagedRow(t *testing.T) { checkDamagedRow(t, openTestDB(t)) }

// checkDamagedRow stores a time that cannot be read, as was once possible, and shows that everything
// else goes on and that the row can be found and deleted. It runs against every supported database.
func checkDamagedRow(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	const year10000 = "10000-01-01T00:59:59.000000000Z"
	late := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -3600))
	ids := make([]uuid.UUID, 2)
	for i := range ids {
		c := &domain.Certificate{
			Name: uuid.NewString(), ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMELetsEncrypt, Domains: []string{"x.test"},
			Status: domain.StatusIssued, RenewalEnabled: true, SunsetAt: &late,
		}
		if err := s.CreateCertificate(ctx, c); err == nil {
			t.Fatal("stored a time that cannot be read")
		}
		c.SunsetAt = nil
		if err := s.CreateCertificate(ctx, c); err != nil {
			t.Fatal(err)
		}
		v := &domain.CertificateVersion{CertificateID: c.ID, NotAfter: late}
		if err := s.InsertCertificateVersion(ctx, v); err == nil {
			t.Fatal("stored an expiry that cannot be read")
		}
		v.NotAfter = time.Now()
		if err := s.InsertCertificateVersion(ctx, v); err != nil {
			t.Fatal(err)
		}
		ids[i] = c.ID
	}
	cred := adminCredential("late", time.Hour)
	key, err := s.CreateCredential(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	for q, id := range map[string]string{
		`UPDATE certificates SET sunset_at = ? WHERE id = ?`: ids[0].String(), `UPDATE credentials SET expires_at = ? WHERE id = ?`: cred.ID.String(),
	} {
		if _, err := s.db.Exec(s.db.Rebind(q), year10000, id); err != nil {
			t.Fatal(err)
		}
	}

	candidates, err := s.ListRenewalCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[uuid.UUID]bool{}
	for _, c := range candidates {
		found[c.CertificateID] = true
	}
	if found[ids[0]] || !found[ids[1]] {
		t.Errorf("candidates %+v", candidates)
	}
	list, err := s.ListCertificates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found = map[uuid.UUID]bool{}
	for _, c := range list {
		found[c.ID] = true
	}
	if !found[ids[0]] || !found[ids[1]] {
		t.Errorf("certificates %+v", list)
	}
	if c, err := s.GetCertificate(ctx, ids[0]); err != nil || c == nil || c.ID != ids[0] {
		t.Errorf("certificate %+v %v", c, err)
	}
	if creds, err := s.ListCredentials(ctx); err != nil || len(creds) != 1 || creds[0].ID != cred.ID {
		t.Errorf("credentials %+v %v", creds, err)
	}
	if _, err := s.ValidateCredential(ctx, key); err == nil {
		t.Error("a key with an unknown expiry works")
	}
	if err := errors.Join(s.DeleteCertificate(ctx, ids[0]), s.DeleteCredential(ctx, cred.ID)); err != nil {
		t.Error(err)
	}
}

func TestStore_orphans(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkOrphans(t, db, dialectSQLite, "PRAGMA foreign_keys = OFF", "PRAGMA foreign_keys = ON")
}

// checkOrphans upgrades a database with rows whose certificate is gone. off and on control foreign
// keys for one connection. It runs against every supported database.
func checkOrphans(t *testing.T, db *sqlx.DB, dialect, off, on string) {
	t.Helper()
	ctx := t.Context()
	if err := migrateTo(ctx, db, dialect, 6); err != nil {
		t.Fatal(err)
	}
	gone, version := uuid.NewString(), uuid.NewString()
	const at = "2026-01-01T00:00:00.000000000Z"
	func() {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{off, nil},
			{"INSERT INTO cert_request_issuances VALUES (?, ?, ?, ?, 'leaf', '', 'version-key', 'acme', NULL, NULL, NULL, ?)", []any{version, gone, at, at, at}},
			{"INSERT INTO manual_csrs VALUES (?, 'csr', 'csr-key', ?)", []any{gone, at}},
			{"INSERT INTO manual_certs VALUES (?, 'cert', '', 'manual-key', ?)", []any{gone, at}},
			{on, nil},
		} {
			if _, err := c.ExecContext(ctx, db.Rebind(q.sql), q.args...); err != nil {
				t.Fatal(q.sql, err)
			}
		}
	}()
	if err := Migrate(ctx, db, dialect); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(db, dialect)
	if n, err := s.EnableEncryption(ctx, testMasterKey(t)); err != nil || n != 3 {
		t.Fatalf("encrypted %d of 3 keys, %v", n, err)
	}
	for _, o := range []struct{ query, id, label, want string }{
		{"SELECT private_key_pem FROM orphaned_versions WHERE id = ?", version, "issuance-key", "version-key"},
		{"SELECT private_key_pem FROM orphaned_manual_csrs WHERE request_id = ?", gone, "manual-csr-key", "csr-key"},
		{"SELECT key_pem FROM orphaned_manual_certs WHERE request_id = ?", gone, "manual-cert-key", "manual-key"},
	} {
		var stored string
		if err := db.Get(&stored, db.Rebind(o.query), o.id); err != nil {
			t.Fatal(o.query, err)
		}
		if got, err := s.openKey(ctx, stored, o.label, o.id); err != nil || string(got) != o.want || stored == o.want {
			t.Errorf("%s: %q %v", o.query, got, err)
		}
	}
}
