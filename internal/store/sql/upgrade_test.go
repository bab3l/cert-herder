package sqlstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/apikey"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func testLeaf(t *testing.T, serial int64) (pemText, fingerprint string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:])
}

func TestStore_upgrade(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkUpgrade(t, db, dialectSQLite)
}

// checkUpgrade fills a database as the version before tenants did, then upgrades it. Labels and
// table names are written out, because constants would hide a change to them. It runs against every
// supported database, starting from an empty one.
func checkUpgrade(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	if err := migrateTo(ctx, db, dialect, 6); err != nil {
		t.Fatal(err)
	}
	insert := func(table string, values ...any) {
		t.Helper()
		marks := ""
		for range values {
			marks += ", ?"
		}
		if _, err := db.Exec(db.Rebind("INSERT INTO "+table+" VALUES ("+marks[2:]+")"), values...); err != nil {
			t.Fatal(table, err)
		}
	}
	master := testMasterKey(t)
	dataKey := uuid.NewString()
	wrapped, err := master.NewWrappedDataKey(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := master.NewSealer(dataKey, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(label, id, secret string) string {
		t.Helper()
		v, err := sealer.Seal([]byte(secret), label+":"+id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	const t1, t2, t3 = "2026-01-01T00:00:00.000000000Z", "2026-02-01T00:00:00.000000000Z", "2026-03-01T00:00:00.000000000Z"
	ids := make([]uuid.UUID, 3)
	for i := range ids {
		ids[i] = uuid.New()
	}
	acme, dup, odd := ids[0].String(), ids[1].String(), ids[2].String()
	oldVersion, newVersion, account, job, event := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	leaf, fingerprint := testLeaf(t, 0xabc)

	insert("data_keys", dataKey, "default", 1, wrapped, master.ID(), 1, t1)
	for _, c := range []struct{ id, name, kind, created string }{{acme, "shop", "acme", t1}, {dup, "shop", "manual", t2}, {odd, "my old cert!", "manual", t3}} {
		insert("cert_requests", c.id, c.name, c.kind, "letsencrypt", nil, "http-01", "issued", `["Shop.test"]`, `{"k":"v"}`, c.created, c.created,
			1, nil, 3600, nil, 2, t3)
	}
	// The newer version is stored first.
	insert("cert_request_issuances", newVersion, acme, t2, t3, leaf, "chain", seal("issuance-key", newVersion, "new-key"), "acme", nil, nil, nil, t2)
	insert("cert_request_issuances", oldVersion, acme, t1, t2, "not a certificate", "", seal("issuance-key", oldVersion, "old-key"), "acme", nil, nil, nil, t1)
	insert("manual_csrs", dup, "csr", seal("manual-csr-key", dup, "csr-key"), t1)
	insert("manual_certs", dup, "cert", "chain", seal("manual-cert-key", dup, "manual-key"), t1)
	insert("acme_accounts", account, "https://ca.test", "", seal("acme-account-key", account, encodeACMEAccountKeyPEMEnc([]byte("account-key"))), t1, t1)
	insert("audit_events", event, "alice", "cert.create", "cert_request", acme, nil, t1)
	insert("jobs", job, "default", "cert.renew_due", acme, "queued", 1, 3, 5, "", 0, "boom", "scheduler", "", "", 5, 5, 0)
	insert("http01_tokens", "tok", "answer", time.Now().UnixMilli())
	full, keyID, secret, err := apikey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := apikey.HashSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	insert("api_keys", uuid.NewString(), "ci", keyID, hash, "2099-01-01T00:00:00Z", nil, t1)

	for range 2 { // the second start must change nothing
		if err := Migrate(ctx, db, dialect); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestStore(db, dialect)
	if n, err := s.EnableEncryption(ctx, master); err != nil || n != 0 {
		t.Fatalf("encrypted %d, %v", n, err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	c, err := s.GetCertificate(ctx, ids[0])
	must(err)
	if c == nil || c.Name != "shop" || c.Domains[0] != "Shop.test" || c.Metadata["k"] != "v" || c.Status != domain.StatusIssued ||
		c.Source != domain.SourceACME || c.RenewalFailures != 2 || c.RenewalNextAttemptAt == nil || *c.RenewalLeadSeconds != 3600 || c.KeyExposed {
		t.Fatalf("certificate %+v", c)
	}
	versions, err := s.ListVersions(ctx, ids[0])
	must(err)
	if len(versions) != 2 || versions[0].ID.String() != newVersion || versions[0].Sequence != 2 || versions[1].Sequence != 1 {
		t.Fatalf("versions %+v", versions)
	}
	if v := versions[0]; v.Fingerprint != fingerprint || v.Serial != "abc" || versions[1].Fingerprint != "" {
		t.Fatalf("identity %q %q %q", v.Fingerprint, v.Serial, versions[1].Fingerprint)
	}
	newKey, err1 := s.GetVersionKey(ctx, ids[0], versions[0].ID)
	oldKey, err2 := s.GetVersionKey(ctx, ids[0], versions[1].ID)
	_, csrKey, err3 := s.GetCSRKey(ctx, ids[1])
	manual, err4 := s.GetManualCert(ctx, ids[1])
	_, accountKey, err5 := s.GetACMEAccountKeyEnc(ctx, "https://ca.test", "")
	must(errors.Join(err1, err2, err3, err4, err5))
	for want, got := range map[string][]byte{"new-key": newKey, "old-key": oldKey, "csr-key": csrKey, "manual-key": manual.PrivateKeyPEM, "account-key": accountKey} {
		if string(got) != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}

	p, err := s.ValidateCredential(ctx, full)
	must(err)
	if p.Role != domain.RoleAdmin || p.TenantID != domain.DefaultTenant || p.Actor != "apikey:ci" {
		t.Errorf("principal %+v", p)
	}
	events, err := s.ListRecent(ctx, domain.DefaultTenant, 10)
	must(err)
	jobs, err := s.ListJobs(ctx, ids[0])
	must(err)
	if len(events) != 1 || len(jobs) != 1 || jobs[0].ID.String() != job || jobs[0].LastError != "boom" {
		t.Errorf("events %+v jobs %+v", events, jobs)
	}
	if v, ok := s.HTTP01Answer(ctx, "tok"); !ok || v != "answer" {
		t.Errorf("token %q", v)
	}

	// Names that were allowed before stay, also when the certificate is changed.
	for _, id := range ids[1:] {
		c, err := s.GetCertificate(ctx, id)
		must(err)
		c.RenewalEnabled = false
		must(s.UpdateCertificate(ctx, c))
	}
	c, err = s.GetCertificate(ctx, ids[1])
	must(err)
	c.Name = "other"
	must(s.UpdateCertificate(ctx, c))
	c.Name = "shop"
	if err := s.UpdateCertificate(ctx, c); !errors.Is(err, port.ErrExists) {
		t.Errorf("a renamed certificate took a used name: %v", err)
	}
}

func TestStore_databaseRejectsCrossTenantReferences(t *testing.T) {
	checkCrossTenant(t, openTestDB(t))
}

// checkCrossTenant shows that the database itself keeps tenants apart, whatever the program does. It
// runs against every supported database.
func checkCrossTenant(t *testing.T, a testStore) {
	t.Helper()
	ctx := t.Context()
	other := &domain.Tenant{Name: "b-" + uuid.NewString()}
	if err := a.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}
	b := a.Tenant(other.ID)
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"**"}
	profile := &domain.Profile{Name: "p", NamePatterns: all}
	issuer := &domain.Issuer{Name: "i", Type: domain.IssuerACME, Config: []byte("{}")}
	dest := &domain.Destination{Name: "d", Type: domain.DestinationVaultKV, Config: []byte("{}")}
	consumer := &domain.Consumer{Name: "c", NamePatterns: all}
	newCert := func() *domain.Certificate {
		return &domain.Certificate{Name: uuid.NewString(), ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusDraft}
	}
	cert, own := newCert(), newCert()
	ok(errors.Join(a.CreateProfile(ctx, profile), a.CreateIssuer(ctx, issuer), a.CreateDestination(ctx, dest), a.CreateConsumer(ctx, consumer),
		a.CreateCertificate(ctx, cert), b.CreateCertificate(ctx, own)))
	version := &domain.CertificateVersion{CertificateID: cert.ID}
	ok(a.InsertCertificateVersion(ctx, version))

	with := func(change func(*domain.Certificate)) *domain.Certificate {
		c := newCert()
		change(c)
		return c
	}
	for name, err := range map[string]error{
		"certificate, consumer": b.CreateCertificate(ctx, with(func(c *domain.Certificate) { c.ConsumerID = &consumer.ID })),
		"certificate, profile":  b.CreateCertificate(ctx, with(func(c *domain.Certificate) { c.ProfileID = &profile.ID })),
		"certificate, issuer":   b.CreateCertificate(ctx, with(func(c *domain.Certificate) { c.IssuerID = &issuer.ID })),
		"certificate, destination": b.CreateCertificate(ctx, with(func(c *domain.Certificate) {
			c.Destinations = []domain.CertificateDestination{{ID: dest.ID, Path: "p"}}
		})),
		"consumer, profile":    b.CreateConsumer(ctx, &domain.Consumer{Name: "1", NamePatterns: all, ProfileIDs: []uuid.UUID{profile.ID}}),
		"consumer, issuer":     b.CreateConsumer(ctx, &domain.Consumer{Name: "2", NamePatterns: all, IssuerIDs: []uuid.UUID{issuer.ID}}),
		"version, certificate": b.InsertCertificateVersion(ctx, &domain.CertificateVersion{CertificateID: cert.ID}),
		"CSR, certificate":     b.SaveCSR(ctx, cert.ID, nil, nil),
		"manual, certificate":  b.SaveManualCert(ctx, cert.ID, domain.ManualCertArtifacts{}),
		"delivery, version":    b.SaveDelivery(ctx, &domain.Delivery{VersionID: version.ID, DestinationID: dest.ID, State: domain.DeliveryPending}),
		"unknown tenant":       a.Tenant("nobody").CreateCertificate(ctx, newCert()),
		"empty tenant":         a.Tenant("").CreateCertificate(ctx, newCert()),
	} {
		if !errors.Is(err, port.ErrBadReference) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := b.CreateCredential(ctx, &domain.Credential{
		Name: "x", Role: domain.RoleConsumer, ConsumerID: &consumer.ID, ExpiresAt: time.Now().Add(time.Hour),
	}); !errors.Is(err, port.ErrBadReference) {
		t.Errorf("credential, consumer: got %v", err)
	}
	// Changes to the other tenant's rows find nothing.
	for name, err := range map[string]error{
		"status": b.SetStatus(ctx, cert.ID, domain.StatusRevoked),
		"delete": b.DeleteCertificate(ctx, cert.ID), "delete profile": b.DeleteProfile(ctx, profile.ID),
	} {
		if !errors.Is(err, port.ErrNotFound) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := b.UpdateCertificate(ctx, cert); !errors.Is(err, port.ErrChanged) {
		t.Errorf("update: got %v", err)
	}
	// Neither do reads of what has no ID of its own.
	ok(a.SaveACMEAccountKeyEnc(ctx, "https://ca.test/"+version.ID.String(), "", []byte("account")))
	if _, enc, err := b.GetACMEAccountKeyEnc(ctx, "https://ca.test/"+version.ID.String(), ""); err == nil && len(enc) > 0 {
		t.Error("read another tenant's ACME account")
	}
	if s, err := b.CertificateStats(ctx); err != nil || s.Total != 1 {
		t.Errorf("counted %d certificates of 1, %v", s.Total, err)
	}
	ok(a.Append(ctx, domain.DefaultTenant, &domain.AuditEvent{Actor: "alice", Action: domain.AuditCertCreate}))
	if events, err := a.ListRecent(ctx, other.ID, 10); err != nil || len(events) != 0 {
		t.Errorf("read another tenant's audit log: %+v %v", events, err)
	}
	if claimed, err := b.ClaimRenewal(ctx, cert.ID, time.Now(), time.Now()); err != nil || claimed {
		t.Errorf("claimed: %v %v", claimed, err)
	}
	// A token is answered for whoever asks, but another tenant cannot replace or remove it.
	ok(a.HTTP01Tokens().Put(ctx, "tok-"+version.ID.String(), "a"))
	_ = b.HTTP01Tokens().Put(ctx, "tok-"+version.ID.String(), "b")
	ok(b.HTTP01Tokens().Delete(ctx, "tok-"+version.ID.String()))
	if v, _ := a.HTTP01Answer(ctx, "tok-"+version.ID.String()); v != "a" {
		t.Errorf("token %q", v)
	}
}

// Each tenant's secrets have their own key, so a row moved to another tenant is unreadable.
func TestStore_eachTenantHasItsOwnKey(t *testing.T) {
	a := openTestDB(t)
	ctx := t.Context()
	if _, err := a.EnableEncryption(ctx, testMasterKey(t)); err != nil {
		t.Fatal(err)
	}
	other := &domain.Tenant{Name: "b"}
	if err := a.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}
	b := a.Tenant(other.ID)
	id := uuid.New()
	for _, s := range []port.TenantStore{a, b} {
		if err := s.CreateIssuer(ctx, &domain.Issuer{ID: id, Name: "i", Type: domain.IssuerACME, Config: []byte("{}"), Secrets: domain.Secrets{"s": "x"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.GetIssuer(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`UPDATE issuers SET secrets = (SELECT secrets FROM issuers WHERE tenant_id = 'default') WHERE tenant_id <> 'default'`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetIssuer(ctx, id); err == nil {
		t.Fatal("read another tenant's secret")
	}
}
