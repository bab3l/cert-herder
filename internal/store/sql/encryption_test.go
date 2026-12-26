package sqlstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
)

const testKeyMarker = "very-private-material"

func testMasterKey(t *testing.T) *keystore.MasterKey {
	t.Helper()
	s, err := keystore.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := keystore.ParseMasterKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// keyFixture stores one private key in every column that holds them.
type keyFixture struct{ id uuid.UUID }

func (f *keyFixture) write(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	f.id = uuid.New()
	key := []byte(testKeyMarker)
	req := &domain.CertRequest{ID: f.id, Name: "k", ProviderKind: domain.ProviderKindACME, Domains: []string{"k.test"}, Status: domain.StatusIssued}
	now := time.Now().UTC()
	for _, err := range []error{
		s.CreateCertRequest(ctx, req),
		s.InsertCertificateIssuance(ctx, &domain.CertificateIssuance{RequestID: f.id, NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: key}),
		s.SaveCSR(ctx, f.id, []byte("csr"), key),
		s.SaveManualCert(ctx, f.id, domain.ManualCertArtifacts{CertificatePEM: []byte("cert"), PrivateKeyPEM: key}),
		s.SaveACMEAccountKeyEnc(ctx, "https://ca.test/"+f.id.String(), "", key),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f *keyFixture) read(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	iss, err1 := s.GetLatestIssuance(ctx, f.id)
	_, csrKey, err2 := s.GetCSRKey(ctx, f.id)
	man, err3 := s.GetManualCert(ctx, f.id)
	_, acct, err4 := s.GetACMEAccountKeyEnc(ctx, "https://ca.test/"+f.id.String(), "")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][]byte{"issuance": iss.PrivateKeyPEM, "csr": csrKey, "manual": man.PrivateKeyPEM, "account": acct} {
		if string(got) != testKeyMarker {
			t.Errorf("%s key: got %q", name, got)
		}
	}
}

func assertAllSealed(t *testing.T, db *sqlx.DB) {
	t.Helper()
	for _, c := range encryptedColumns {
		var vals []string
		if err := db.Select(&vals, "SELECT "+c.column+" FROM "+c.table); err != nil {
			t.Fatal(err)
		}
		if len(vals) == 0 {
			t.Errorf("%s: no rows to check", c.table)
		}
		for _, v := range vals {
			if !keystore.IsSealed(v) || strings.Contains(v, testKeyMarker) {
				t.Errorf("%s.%s is not encrypted: %q", c.table, c.column, v)
			}
		}
	}
}

// checkEncryption runs against every supported database, starting from an empty one.
func checkEncryption(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	if err := Migrate(ctx, db, dialect); err != nil {
		t.Fatal(err)
	}
	var legacy, fresh keyFixture
	legacy.write(t, New(db, dialect))

	master := testMasterKey(t)
	s := New(db, dialect)
	if n, err := s.EnableEncryption(ctx, master); err != nil || n != len(encryptedColumns) {
		t.Fatalf("encrypted %d existing keys, err %v", n, err)
	}
	fresh.write(t, s)
	assertAllSealed(t, db)
	legacy.read(t, s)
	fresh.read(t, s)

	restarted := New(db, dialect)
	if n, err := restarted.EnableEncryption(ctx, master); err != nil || n != 0 {
		t.Fatalf("restart: encrypted %d, err %v", n, err)
	}
	legacy.read(t, restarted)

	if _, err := New(db, dialect).EnableEncryption(ctx, testMasterKey(t)); !errors.Is(err, keystore.ErrWrongMasterKey) {
		t.Fatalf("wrong master key: %v", err)
	}
	if _, err := New(db, dialect).GetLatestIssuance(ctx, legacy.id); err == nil {
		t.Fatal("reading an encrypted key without a master key must fail")
	}

	// A key copied onto another row must not decrypt there.
	if _, err := db.Exec(db.Rebind(`UPDATE manual_certs SET key_pem =
		(SELECT key_pem FROM manual_certs WHERE request_id = ?) WHERE request_id = ?`), fresh.id.String(), legacy.id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetManualCert(ctx, legacy.id); err == nil {
		t.Fatal("a swapped key was accepted")
	}
}

func TestStore_encryption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enc.db")
	db, err := Open(dialectSQLite, "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	checkEncryption(t, db, dialectSQLite)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(testKeyMarker)) {
		t.Fatal("plaintext key left in the database file")
	}
}

// A crash after the rows were encrypted but before VACUUM must not leave plaintext for good.
func TestStore_encryption_resumesAfterCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.db")
	db, err := Open(dialectSQLite, "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(t.Context(), db, dialectSQLite); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		var f keyFixture
		f.write(t, New(db, dialectSQLite))
	}
	hasPlaintext := func() bool {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(raw, []byte(testKeyMarker))
	}
	master := testMasterKey(t)
	crashed := New(db, dialectSQLite)
	if err := crashed.loadSealer(t.Context(), master); err != nil {
		t.Fatal(err)
	}
	for _, c := range encryptedColumns {
		if _, err := crashed.encryptColumn(t.Context(), c.table, c.idColumn, c.column, c.label); err != nil {
			t.Fatal(err)
		}
	}
	if !hasPlaintext() {
		t.Fatal("test setup: expected leftovers before VACUUM")
	}
	if _, err := New(db, dialectSQLite).EnableEncryption(t.Context(), master); err != nil {
		t.Fatal(err)
	}
	if hasPlaintext() {
		t.Fatal("plaintext left after restart")
	}
}
