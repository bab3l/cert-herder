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

// Nothing uses the table manual_certs any more, but keys that older versions put there are kept, and kept
// encrypted.
func saveOldManualKey(t *testing.T, s testStore, id uuid.UUID, key []byte) error {
	t.Helper()
	sealed, err := s.sealKey(t.Context(), key, labelManualCertKey, id.String())
	if err != nil {
		return err
	}
	_, err = s.db.Exec(s.db.Rebind(`INSERT INTO manual_certs (tenant_id, certificate_id, cert_pem, chain_pem, key_pem, updated_at)
		VALUES (?, ?, 'cert', '', ?, '2026-01-01T00:00:00Z')`), s.tenant, id.String(), sealed)
	return err
}

func oldManualKey(t *testing.T, s testStore, id uuid.UUID) ([]byte, error) {
	t.Helper()
	var sealed string
	if err := s.db.Get(&sealed, s.db.Rebind(`SELECT key_pem FROM manual_certs WHERE certificate_id = ?`), id.String()); err != nil {
		t.Fatal(err)
	}
	return s.openKey(t.Context(), sealed, labelManualCertKey, id.String())
}

// keyFixture stores one private key in every column that holds them.
type keyFixture struct{ id uuid.UUID }

func (f *keyFixture) write(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	f.id = uuid.New()
	key := []byte(testKeyMarker)
	secrets := domain.Secrets{"s": testKeyMarker}
	req := &domain.Certificate{ID: f.id, Name: f.id.String(), ProviderKind: domain.ProviderKindACME, Domains: []string{"k.test"}, Status: domain.StatusIssued}
	now := time.Now().UTC()
	credential := &domain.Credential{ID: f.id, Name: "k", Role: domain.RoleAdmin, ExpiresAt: now.Add(time.Hour)}
	if _, err := s.CreateCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	claim, err := s.ClaimRequest(ctx, f.request(), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		s.CreateCertificate(ctx, req),
		s.InsertCertificateVersion(ctx, &domain.CertificateVersion{CertificateID: f.id, NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: key}),
		s.SaveCSR(ctx, f.id, []byte("csr"), key),
		saveOldManualKey(t, s, f.id, key),
		s.SaveACMEAccountKeyEnc(ctx, "https://ca.test/"+f.id.String(), "", key),
		s.CreateIssuer(ctx, &domain.Issuer{ID: f.id, Name: f.id.String(), Type: domain.IssuerACME, Config: []byte("{}"), Secrets: secrets}),
		s.CreateDestination(ctx, &domain.Destination{ID: f.id, Name: f.id.String(), Type: domain.DestinationVaultKV, Config: []byte("{}"), Secrets: secrets}),
		s.CreateAuthorities(ctx, []*domain.Authority{{ID: f.id, IssuerID: f.id, State: domain.AuthorityReady, PublicKeyHash: f.id.String(), SubjectKey: f.id.String(), CRLID: f.id.String(), PrivateKeyPEM: key}}, nil),
		s.AnswerRequest(ctx, claim, domain.StoredAnswer{Status: 201, Body: key}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f *keyFixture) request() domain.IdempotentRequest {
	return domain.IdempotentRequest{CredentialID: f.id, Key: "once", Digest: []byte("digest"), APIKey: testKeyMarker}
}

func (f *keyFixture) read(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	v, err1 := s.GetLatestVersion(ctx, f.id)
	if err1 != nil {
		t.Fatal(err1)
	}
	versionKey, err1 := s.GetVersionKey(ctx, f.id, v.ID)
	_, csrKey, err2 := s.GetCSRKey(ctx, f.id)
	man, err3 := oldManualKey(t, s, f.id)
	_, acct, err4 := s.GetACMEAccountKeyEnc(ctx, "https://ca.test/"+f.id.String(), "")
	issuer, err5 := s.GetIssuer(ctx, f.id)
	dest, err6 := s.GetDestination(ctx, f.id)
	caKey, err7 := s.GetAuthorityKey(ctx, f.id)
	claim, err8 := s.ClaimRequest(ctx, f.request(), time.Now())
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8); err != nil {
		t.Fatal(err)
	}
	if claim.Answer == nil {
		t.Fatal("the stored answer is gone")
	}
	for name, got := range map[string][]byte{"version": versionKey, "csr": csrKey, "manual": man, "account": acct,
		"issuer": []byte(issuer.Secrets["s"]), "destination": []byte(dest.Secrets["s"]), "ca": caKey,
		"API key": []byte(claim.APIKey), "answer": claim.Answer.Body} {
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
	legacy.write(t, newTestStore(db, dialect))

	master := testMasterKey(t)
	s := newTestStore(db, dialect)
	if n, err := s.EnableEncryption(ctx, master); err != nil || n != len(encryptedColumns) {
		t.Fatalf("encrypted %d existing keys, err %v", n, err)
	}
	fresh.write(t, s)
	assertAllSealed(t, db)
	legacy.read(t, s)
	fresh.read(t, s)

	restarted := newTestStore(db, dialect)
	if n, err := restarted.EnableEncryption(ctx, master); err != nil || n != 0 {
		t.Fatalf("restart: encrypted %d, err %v", n, err)
	}
	legacy.read(t, restarted)

	if _, err := New(db, dialect).EnableEncryption(ctx, testMasterKey(t)); !errors.Is(err, keystore.ErrWrongMasterKey) {
		t.Fatalf("wrong master key: %v", err)
	}
	if _, err := oldManualKey(t, newTestStore(db, dialect), legacy.id); err == nil {
		t.Fatal("reading an encrypted key without a master key must fail")
	}

	// A key copied onto another row must not decrypt there.
	if _, err := db.Exec(db.Rebind(`UPDATE manual_certs SET key_pem =
		(SELECT key_pem FROM manual_certs WHERE certificate_id = ?) WHERE certificate_id = ?`), fresh.id.String(), legacy.id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := oldManualKey(t, s, legacy.id); err == nil {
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
		f.write(t, newTestStore(db, dialectSQLite))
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
	crashed.master = master
	if _, err := crashed.sealer(t.Context(), domain.DefaultTenant); err != nil {
		t.Fatal(err)
	}
	for _, c := range encryptedColumns {
		if _, err := crashed.encryptColumn(t.Context(), domain.DefaultTenant, c.table, c.idColumn, c.column, c.label); err != nil {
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
