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
	"fmt"
	"maps"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/apikey"
	"github.com/cert-herder/cert-herder/internal/crypto"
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
	manualKey, err4 := oldManualKey(t, s, ids[1])
	_, accountKey, err5 := s.GetACMEAccountKeyEnc(ctx, "https://ca.test", "")
	must(errors.Join(err1, err2, err3, err4, err5))
	for want, got := range map[string][]byte{"new-key": newKey, "old-key": oldKey, "csr-key": csrKey, "manual-key": manualKey, "account-key": accountKey} {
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

func TestStore_upgradeFromV010(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkUpgradeFromV010(t, db, dialectSQLite)
}

// checkUpgradeFromV010 fills a database as v0.1.0 did, with every kind of certificate in every state, then upgrades
// it. Everything that was there must be there after it.
func checkUpgradeFromV010(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(migrateTo(ctx, db, dialect, 8))
	type row = map[string]any
	insert := func(table string, r row) {
		t.Helper()
		r["tenant_id"] = "default"
		columns := slices.Sorted(maps.Keys(r))
		_, err := db.NamedExec("INSERT INTO "+table+" ("+strings.Join(columns, ", ")+") VALUES (:"+strings.Join(columns, ", :")+")", r)
		if err != nil {
			t.Fatal(table, err)
		}
	}
	const at, later = "2026-01-01T00:00:00.000000000Z", "2027-01-01T00:00:00.000000000Z"
	id := uuid.NewString
	profile, issuer, destination, consumer := id(), id(), id(), id()
	insert("profiles", row{"id": profile, "name": "p", "usage": "both", "key_type": "ec256", "reuse_key": 1, "name_patterns_json": `["**"]`, "created_at": 1, "updated_at": 1})
	insert("issuers", row{"id": issuer, "name": "i", "type": "acme", "config_json": `{"directory_url":"https://ca.test"}`, "secrets": "", "created_at": 1, "updated_at": 1})
	insert("destinations", row{"id": destination, "name": "d", "type": "vault_kv", "config_json": "{}", "secrets": "", "created_at": 1, "updated_at": 1})
	insert("consumers", row{"id": consumer, "name": "c", "name_patterns_json": `["**"]`, "created_at": 1, "updated_at": 1})
	insert("consumer_profiles", row{"consumer_id": consumer, "profile_id": profile})
	insert("consumer_issuers", row{"consumer_id": consumer, "issuer_id": issuer})
	insert("audit_events", row{"id": id(), "actor": "a", "action": "cert.create", "resource_type": "certificate", "resource_id": "x", "created_at": at})
	insert("acme_accounts", row{"id": id(), "directory_url": "https://ca.test", "eab_kid": "", "account_key_pem_enc": "key", "created_at": at, "updated_at": at})

	leaf, fingerprint := testLeaf(t, 0xabc)
	hashes := map[string]string{} // by version
	kinds := map[string]row{
		"provider": {"provider_kind": "acme", "acme_provider": "letsencrypt", "challenge_type": "http-01", "source": "acme"},
		"custom":   {"provider_kind": "acme", "acme_provider": "custom", "custom_acme_url": "https://old.test/dir", "challenge_type": "dns-01", "source": "acme"},
		"issuer":   {"provider_kind": "acme", "issuer_id": issuer, "profile_id": profile, "consumer_id": consumer, "challenge_type": "dns-01", "source": "acme"},
		"manual":   {"provider_kind": "manual", "source": "manual"},
		"imported": {"provider_kind": "manual", "source": "import"},
	}
	var certificates []string
	for name, kind := range kinds {
		for i, status := range []string{"draft", "pending_validation", "issued", "failed", "renewing", "revoked"} {
			c := id()
			certificates = append(certificates, c)
			r := row{
				"id": c, "name": name + "-" + status, "status": status, "domains_json": `["a.test"]`, "metadata_json": `{"k":"v"}`, "key_exposed": i % 2,
				"renewal_enabled": 1, "sunset_at": later, "renewal_lead_seconds": 60, "renewal_failures": i, "created_at": at, "updated_at": at,
			}
			maps.Copy(r, kind)
			insert("certificates", r)
			insert("certificate_destinations", row{"certificate_id": c, "destination_id": destination, "path": c})
			insert("jobs", row{"id": id(), "kind": "cert.renew", "subject_id": c, "state": "queued", "max_attempts": 3, "run_at": 5, "requested_by": "a", "created_at": 5, "updated_at": 5})
			insert("manual_csrs", row{"certificate_id": c, "csr_pem": "csr", "private_key_pem": "csr-key", "updated_at": at})
			insert("manual_certs", row{"certificate_id": c, "cert_pem": "cert", "chain_pem": "", "key_pem": "manual-key", "updated_at": at})
			for sequence, text := range []string{"cannot be read", leaf} {
				v := id()
				r := row{
					"id": v, "certificate_id": c, "sequence": sequence + 1, "not_before": at, "not_after": later, "leaf_pem": text, "chain_pem": "chain", "private_key_pem": "key-" + v,
					"provider_kind": kind["provider_kind"], "acme_provider": kind["acme_provider"], "fingerprint": "", "serial": "", "renew_after": 7, "renew_check_at": 8, "created_at": at,
				}
				if text == leaf {
					r["fingerprint"], r["serial"], hashes[v] = fingerprint, "abc", crypto.CertificateKeyHash([]byte(leaf))
				}
				insert("certificate_versions", r)
				insert("deliveries", row{"id": id(), "version_id": v, "destination_id": destination, "state": "delivered", "revision": "1", "last_error": "", "delivered_at": 9, "path": "p", "created_at": 9, "updated_at": 9})
			}
		}
	}

	// content returns the rows of a table as text, with only the given columns or, without any, all.
	content := func(table string, columns []string) ([]string, []string) {
		t.Helper()
		what := "*"
		if columns != nil {
			what = strings.Join(columns, ", ")
		}
		rows, err := db.Queryx("SELECT " + what + " FROM " + table)
		must(err)
		defer func() { _ = rows.Close() }()
		columns, err = rows.Columns()
		must(err)
		var out []string
		for rows.Next() {
			values, err := rows.SliceScan()
			must(err)
			text := ""
			for i, v := range values {
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				text += fmt.Sprintf("%s=%v ", columns[i], v)
			}
			out = append(out, text)
		}
		must(rows.Err())
		slices.Sort(out)
		return columns, out
	}
	tables := []string{
		"tenants", "profiles", "issuers", "destinations", "consumers", "consumer_profiles", "consumer_issuers", "certificates", "certificate_versions",
		"certificate_destinations", "deliveries", "manual_csrs", "manual_certs", "acme_accounts", "audit_events", "jobs",
	}
	columns, before := map[string][]string{}, map[string][]string{}
	for _, table := range tables {
		columns[table], before[table] = content(table, nil)
	}
	for range 2 { // the second start must change nothing
		must(Migrate(ctx, db, dialect))
	}
	for _, table := range tables {
		if _, after := content(table, columns[table]); len(after) == 0 || !slices.Equal(after, before[table]) {
			t.Errorf("%s has changed:\n%s\n%s", table, strings.Join(before[table], "\n"), strings.Join(after, "\n"))
		}
	}

	s := newTestStore(db, dialect)
	for _, c := range certificates {
		versions, err := s.ListVersions(ctx, uuid.MustParse(c))
		must(err)
		if len(versions) != 2 {
			t.Fatalf("%d versions", len(versions))
		}
		for _, v := range versions {
			if v.PublicKeyHash != hashes[v.ID.String()] || v.RevokedAt != nil || v.RevocationReason != "" {
				t.Errorf("version %d: key %q, revoked %v", v.Sequence, v.PublicKeyHash, v.RevokedAt)
			}
		}
	}
	// What is revoked now counts for the versions from then.
	must(s.MarkVersionRevoked(ctx, fingerprint, domain.RevokedKeyCompromise, time.Now()))
	list, err := s.ListCertificates(ctx)
	must(err)
	if len(list) != len(certificates) {
		t.Errorf("%d certificates", len(list))
	}
	for _, c := range list {
		if c.Status != domain.StatusRevoked || !c.KeyExposed {
			t.Errorf("%s: %s, exposed %v", c.Name, c.Status, c.KeyExposed)
		}
	}
}
