package sqlstore

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
)

type caFixture struct {
	*testing.T
	issuer *domain.Issuer
	ca     *certtest.Cert
}

func newCAFixture(t *testing.T, s testStore) *caFixture {
	t.Helper()
	f := &caFixture{T: t, issuer: &domain.Issuer{Name: uuid.NewString(), Type: domain.IssuerBuiltin, Config: []byte("{}")}, ca: certtest.CA(t, nil, "ca")}
	f.must(s.CreateIssuer(t.Context(), f.issuer))
	return f
}

func (f *caFixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *caFixture) authority(root *domain.Authority) *domain.Authority {
	now := time.Now()
	a := &domain.Authority{
		ID: uuid.New(), IssuerID: f.issuer.ID, State: domain.AuthorityReady, PublicKeyHash: uuid.NewString(), SubjectKey: uuid.NewString(), PrivateKeyPEM: []byte("key"), CRLID: uuid.NewString(),
		CertificatePEM: f.ca.PEM(), NotBefore: now, NotAfter: now.Add(time.Hour), CreatedAt: now,
	}
	if root != nil {
		a.RootID = &root.ID
	}
	return a
}

func issuedBy(a *domain.Authority) *domain.IssuedCertificate {
	now := time.Now()
	return &domain.IssuedCertificate{AuthorityID: a.ID, Serial: strings.ReplaceAll(uuid.NewString(), "-", ""), Fingerprint: "f", Names: []string{"a.test"}, NotBefore: now, NotAfter: now.Add(time.Hour), CreatedAt: now}
}

func nextCRL(last int64, revoked []domain.IssuedCertificate) (*domain.SignedCRL, error) {
	now := time.Now()
	return &domain.SignedCRL{DER: []byte(strconv.Itoa(len(revoked))), Number: last + 1, NextUpdate: now.Add(time.Hour), RenewAt: now.Add(time.Minute)}, nil
}

func TestStore_authorities(t *testing.T) { checkAuthorities(t, openTestDB(t)) }

// checkAuthorities runs against every supported database.
func checkAuthorities(t *testing.T, s testStore) {
	t.Helper()
	ctx, f := t.Context(), newCAFixture(t, s)
	root := f.authority(nil)
	root.Root = true
	first, second := f.authority(root), f.authority(root)
	_, serial := domain.LeafIdentity(first.CertificatePEM)
	record := issuedBy(root)
	record.Serial = serial
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{root, first}, []domain.IssuedCertificate{*record}))
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{second}, nil))
	again := f.authority(nil)
	again.PublicKeyHash = first.PublicKeyHash
	if err := s.CreateAuthorities(ctx, []*domain.Authority{again}, nil); !errors.Is(err, port.ErrExists) {
		t.Errorf("the same key twice: %v", err)
	}
	states := func() string {
		t.Helper()
		list, err := s.ListAuthorities(ctx, f.issuer.ID, time.Now())
		f.must(err)
		var out []string
		for _, id := range []uuid.UUID{root.ID, first.ID, second.ID} {
			i := slices.IndexFunc(list, func(a domain.Authority) bool { return a.ID == id })
			if i < 0 {
				out = append(out, "gone")
				continue
			}
			out = append(out, string(list[i].State)+strconv.FormatInt(list[i].Unexpired, 10))
		}
		return strings.Join(out, " ")
	}

	// Only the active one signs.
	if err := s.RecordIssued(ctx, issuedBy(first)); !errors.Is(err, port.ErrChanged) {
		t.Errorf("signed while ready: %v", err)
	}
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, first.ID, time.Now()))
	leaf := issuedBy(first)
	f.must(s.RecordIssued(ctx, leaf))
	if err := s.RecordIssued(ctx, leaf); err == nil {
		t.Error("the same serial number twice")
	}
	if err := s.ActivateAuthority(ctx, f.issuer.ID, first.ID, time.Now()); !errors.Is(err, port.ErrChanged) || states() != "ready1 active1 ready0" {
		t.Errorf("a failed activation must change nothing: %v, %s", err, states())
	}
	if err := s.ActivateAuthority(ctx, f.issuer.ID, root.ID, time.Now()); !errors.Is(err, port.ErrChanged) {
		t.Errorf("root activated: %v", err)
	}
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, second.ID, time.Now()))
	if got := states(); got != "ready1 retired1 active0" {
		t.Error(got)
	}
	if err := s.RecordIssued(ctx, issuedBy(first)); !errors.Is(err, port.ErrChanged) {
		t.Errorf("signed after retirement: %v", err)
	}

	// A CRL is made when it is due, and a revocation makes it due.
	publish := func(want bool, entries string) {
		t.Helper()
		done, err := s.PublishCRL(ctx, first.ID, time.Now(), nextCRL)
		der, err2 := s.GetCRL(ctx, first.CRLID)
		if f.must(errors.Join(err, err2)); done != want || string(der) != entries {
			t.Errorf("published %v with %s entries, want %v %s", done, der, want, entries)
		}
	}
	publish(true, "0")
	publish(false, "0")
	if done, err := s.RevokeIssued(ctx, first.ID, leaf.Serial, domain.RevokedSuperseded, time.Now()); err != nil || !done {
		t.Fatal(done, err)
	}
	if done, err := s.RevokeIssued(ctx, first.ID, leaf.Serial, domain.RevokedKeyCompromise, time.Now()); err != nil || done {
		t.Error("revoked twice", err)
	}
	broken := errors.New("no")
	if _, err := s.PublishCRL(ctx, first.ID, time.Now(), func(int64, []domain.IssuedCertificate) (*domain.SignedCRL, error) { return nil, broken }); !errors.Is(err, broken) {
		t.Error(err)
	}
	publish(true, "1") // still due after the failure
	if _, err := s.RevokeIssued(ctx, first.ID, "none", domain.RevokedSuperseded, time.Now()); err != nil {
		t.Error(err)
	}
	same := func(last int64, _ []domain.IssuedCertificate) (*domain.SignedCRL, error) {
		return &domain.SignedCRL{Number: last}, nil
	}
	if _, err := s.PublishCRL(ctx, first.ID, time.Now(), same); err == nil {
		t.Error("a CRL number was used twice")
	}
	// Entries stay for a while after the certificate expired.
	if done, err := s.PublishCRL(ctx, first.ID, time.Now().Add(crlGrace), nextCRL); err != nil || !done {
		t.Error(done, err)
	}
	if der, _ := s.GetCRL(ctx, first.CRLID); string(der) != "1" {
		t.Errorf("%s entries just after expiry", der)
	}
	if done, err := s.PublishCRL(ctx, first.ID, time.Now().Add(crlGrace+2*time.Hour), nextCRL); err != nil || !done {
		t.Error(done, err)
	}
	if der, _ := s.GetCRL(ctx, first.CRLID); string(der) != "0" {
		t.Errorf("%s entries long after expiry", der)
	}
	if der, err := s.GetCRL(ctx, "none"); der != nil || err != nil {
		t.Error(der, err)
	}
	due, err := s.ListDueCRLs(ctx, time.Now())
	f.must(err)
	for id, want := range map[uuid.UUID]bool{first.ID: false, second.ID: true, root.ID: true} {
		if slices.Contains(due, domain.DueCRL{TenantID: domain.DefaultTenant, AuthorityID: id}) != want {
			t.Errorf("due %v, want %v", !want, want)
		}
	}

	// Revoking an authority also revokes its certificate at the root.
	f.must(s.RevokeAuthority(ctx, first, domain.RevokedKeyCompromise, time.Now()))
	found, err := s.FindIssued(ctx, serial)
	if err != nil || len(found) == 0 || !slices.ContainsFunc(found, func(i domain.IssuedCertificate) bool {
		return i.AuthorityID == root.ID && i.RevokedAt != nil && i.RevocationReason == domain.RevokedKeyCompromise
	}) {
		t.Errorf("%+v %v", found, err)
	}

	counts, err := s.CountAuthorities(ctx)
	f.must(err)
	i := slices.IndexFunc(counts, func(c domain.AuthorityCount) bool { return c.ID == first.ID })
	if i < 0 || counts[i].Issued != 1 || counts[i].CRLNextUpdate == nil || counts[i].State != domain.AuthorityRetired {
		t.Errorf("%+v", counts)
	}

	// Nothing of use is deleted by accident.
	now := time.Now()
	if err := s.DeleteIssuer(ctx, f.issuer.ID, false); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "CAs") {
		t.Error(err)
	}
	if err := s.DeleteAuthority(ctx, f.issuer.ID, first.ID, false, now); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "not expired") {
		t.Error(err)
	}
	if err := s.DeleteAuthority(ctx, f.issuer.ID, second.ID, false, now); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "active") {
		t.Error(err)
	}
	if err := s.DeleteAuthority(ctx, f.issuer.ID, root.ID, true, now); !errors.Is(err, port.ErrNotFound) {
		t.Error(err)
	}
	f.must(s.DeleteAuthority(ctx, f.issuer.ID, first.ID, false, now.Add(2*time.Hour)))
	if got := states(); got != "ready1 gone active0" {
		t.Error(got)
	}
	third := f.authority(nil)
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{third}, nil))
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, third.ID, now))
	if err := s.DeleteAuthority(ctx, f.issuer.ID, second.ID, false, now); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "root") {
		t.Error(err)
	}

	// The root's key goes once it was replaced by a last CRL.
	f.must(s.MarkKeyExported(ctx, root.ID, now))
	for _, id := range []uuid.UUID{root.ID, second.ID} {
		if err := s.MarkKeyExported(ctx, id, now); !errors.Is(err, port.ErrChanged) {
			t.Errorf("exported: %v", err)
		}
	}
	if err := s.DeleteRootKey(ctx, root.ID, now, func(int64, []domain.IssuedCertificate) (*domain.SignedCRL, error) { return nil, broken }); !errors.Is(err, broken) {
		t.Error(err)
	}
	if key, err := s.GetAuthorityKey(ctx, root.ID); err != nil || string(key) != "key" {
		t.Errorf("%q %v", key, err)
	}
	f.must(s.DeleteRootKey(ctx, root.ID, now, nextCRL))
	if key, err := s.GetAuthorityKey(ctx, root.ID); err != nil || key != nil {
		t.Errorf("%q %v", key, err)
	}
	if der, _ := s.GetCRL(ctx, root.CRLID); string(der) != "1" {
		t.Errorf("last CRL has %q", der)
	}
	if err := s.RecordIssued(ctx, issuedBy(root)); !errors.Is(err, port.ErrChanged) {
		t.Errorf("signed without a key: %v", err)
	}
	// Its last CRL is the only word about the first CA, which was deleted here already.
	if err := s.DeleteAuthority(ctx, f.issuer.ID, second.ID, false, now); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "revoked") {
		t.Error(err)
	}
	f.must(s.DeleteAuthority(ctx, f.issuer.ID, second.ID, false, now.Add(2*time.Hour)))
	f.must(s.DeleteAuthority(ctx, f.issuer.ID, third.ID, true, now))
	if got := states(); got != "gone gone gone" {
		t.Error(got)
	}
	f.must(s.DeleteIssuer(ctx, f.issuer.ID, false))
}

func TestStore_authoritiesTogether(t *testing.T) {
	s := openTestDB(t)
	checkAuthorityRaces(t, []testStore{s, s})
}

// checkAuthorityRaces lets several replicas activate, sign, revoke and publish at once.
func checkAuthorityRaces(t *testing.T, replicas []testStore) {
	t.Helper()
	ctx, s := t.Context(), replicas[0]
	f := newCAFixture(t, s)
	var list []*domain.Authority
	for range 6 {
		a := f.authority(nil)
		f.must(s.CreateAuthorities(ctx, []*domain.Authority{a}, nil))
		list = append(list, a)
	}
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, list[0].ID, time.Now()))

	var mu sync.Mutex
	numbers := map[int64]bool{}
	var recorded, revoked atomic.Int64
	sign := func(last int64, r []domain.IssuedCertificate) (*domain.SignedCRL, error) {
		mu.Lock()
		defer mu.Unlock()
		if numbers[last+1] {
			t.Errorf("CRL number %d was signed twice", last+1)
		}
		numbers[last+1] = true
		return nextCRL(last, r)
	}
	var wg sync.WaitGroup
	for n, r := range replicas {
		wg.Go(func() {
			for i, a := range list[1:] {
				if i%len(replicas) != n {
					continue
				}
				if err := r.ActivateAuthority(ctx, f.issuer.ID, a.ID, time.Now()); err != nil {
					t.Errorf("activate: %v", err)
				}
			}
		})
		wg.Go(func() {
			for i := range 20 {
				c := issuedBy(list[i%len(list)])
				switch err := r.RecordIssued(ctx, c); {
				case err == nil:
					recorded.Add(1)
				case !errors.Is(err, port.ErrChanged):
					t.Errorf("record: %v", err)
				}
			}
		})
		wg.Go(func() {
			for range 10 {
				c := issuedBy(list[0])
				_, err := r.db.Exec(r.db.Rebind("INSERT INTO ca_issued (tenant_id, authority_id, serial, fingerprint, public_key_hash, certificate_id, names_json, not_before, not_after, created_at) VALUES (?, ?, ?, '', '', '', '[]', 0, ?, 0)"),
					string(domain.DefaultTenant), list[0].ID.String(), c.Serial, c.NotAfter.UnixMilli())
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := r.RevokeIssued(ctx, list[0].ID, c.Serial, domain.RevokedSuperseded, time.Now()); err != nil {
					t.Error(err)
				}
				revoked.Add(1)
				if _, err := r.PublishCRL(ctx, list[0].ID, time.Now(), sign); err != nil {
					t.Errorf("publish: %v", err)
				}
			}
		})
	}
	wg.Wait()
	got, err := s.ListAuthorities(ctx, f.issuer.ID, time.Now())
	f.must(err)
	active, issued := 0, int64(0)
	for _, a := range got {
		if a.State == domain.AuthorityActive {
			active++
		}
		issued += a.Issued
	}
	if active != 1 || issued != recorded.Load()+revoked.Load() {
		t.Errorf("%d active, %d recorded of %d", active, issued, recorded.Load()+revoked.Load())
	}
	// Whoever revoked last found the CRL due, or somebody signed one after that.
	if der, err := s.GetCRL(ctx, list[0].CRLID); err != nil || string(der) != strconv.FormatInt(revoked.Load(), 10) {
		t.Errorf("the CRL has %s of %d entries, %v", der, revoked.Load(), err)
	}
}

func TestStore_authoritiesAreOfOneTenant(t *testing.T) {
	s := openTestDB(t)
	ctx, f := t.Context(), newCAFixture(t, s)
	a := f.authority(nil)
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{a}, nil))
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, a.ID, time.Now()))
	leaf := issuedBy(a)
	f.must(s.RecordIssued(ctx, leaf))
	other := &domain.Tenant{Name: "other"}
	f.must(s.CreateTenant(ctx, other))
	o := s.Tenant(other.ID)
	got, err := o.GetAuthority(ctx, a.ID)
	key, err2 := o.GetAuthorityKey(ctx, a.ID)
	list, err3 := o.ListAuthorities(ctx, f.issuer.ID, time.Now())
	found, err4 := o.FindIssued(ctx, leaf.Serial)
	issued, err5 := o.ListIssued(ctx, f.issuer.ID, time.Now())
	done, err6 := o.RevokeIssued(ctx, a.ID, leaf.Serial, domain.RevokedSuperseded, time.Now())
	published, err7 := o.PublishCRL(ctx, a.ID, time.Now(), nextCRL)
	if err := errors.Join(err, err2, err3, err4, err5, err6, err7); err != nil || got != nil || key != nil || len(list)+len(found)+len(issued) != 0 || done || published {
		t.Error(got, key, list, found, issued, done, published, err)
	}
	for _, err := range []error{
		o.ActivateAuthority(ctx, f.issuer.ID, a.ID, time.Now()), o.RecordIssued(ctx, issuedBy(a)), o.MarkKeyExported(ctx, a.ID, time.Now()),
		o.DeleteAuthority(ctx, f.issuer.ID, a.ID, true, time.Now()), o.RevokeAuthority(ctx, a, domain.RevokedSuperseded, time.Now()),
		o.CompleteAuthority(ctx, a), o.DeleteRootKey(ctx, a.ID, time.Now(), nextCRL),
	} {
		if err == nil {
			t.Error("another tenant's CA was changed")
		}
	}
}

func TestStore_revokedVersions(t *testing.T) { checkRevokedVersions(t, openTestDB(t)) }

// checkRevokedVersions runs against every supported database.
func checkRevokedVersions(t *testing.T, s testStore) {
	t.Helper()
	ctx, f := t.Context(), newCAFixture(t, s)
	a := f.authority(nil)
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{a}, nil))
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, a.ID, time.Now()))
	c := &domain.Certificate{Name: "revoked", Domains: []string{"a.test"}, ProviderKind: domain.ProviderKindInternal, IssuerID: &f.issuer.ID, Status: domain.StatusIssued}
	f.must(s.CreateCertificate(ctx, c))
	add := func() *domain.CertificateVersion {
		leaf := certtest.Server(t, f.ca, "a.test")
		v := &domain.CertificateVersion{CertificateID: c.ID, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(), ProviderKind: domain.ProviderKindInternal, CreatedAt: time.Now()}
		f.must(s.InsertCertificateVersion(ctx, v))
		return v
	}
	first, second, third := add(), add(), add()

	issued := issuedBy(a)
	issued.Fingerprint = first.Fingerprint
	f.must(s.RecordIssued(ctx, issued))
	at := time.Now().Truncate(time.Millisecond)
	if done, err := s.RevokeIssued(ctx, a.ID, issued.Serial, domain.RevokedSuperseded, at); err != nil || !done {
		t.Fatal(done, err)
	}
	f.must(s.MarkVersionRevoked(ctx, second.Fingerprint, domain.RevokedKeyCompromise, at))
	f.must(s.MarkVersionRevoked(ctx, second.Fingerprint, domain.RevokedSuperseded, at.Add(time.Hour)))
	for _, want := range []struct {
		id     uuid.UUID
		reason domain.RevocationReason
	}{{first.ID, domain.RevokedSuperseded}, {second.ID, domain.RevokedKeyCompromise}, {third.ID, ""}} {
		v, err := s.GetVersion(ctx, c.ID, want.id)
		f.must(err)
		if v.RevocationReason != want.reason || (v.RevokedAt != nil) != (want.reason != "") || v.RevokedAt != nil && !v.RevokedAt.Equal(at) {
			t.Errorf("got %v %q, want %q", v.RevokedAt, v.RevocationReason, want.reason)
		}
	}
}

func TestStore_revocationEffects(t *testing.T) { checkRevocationEffects(t, openTestDB(t)) }

// checkRevocationEffects runs against every supported database.
func checkRevocationEffects(t *testing.T, s testStore) {
	t.Helper()
	ctx, f, now := t.Context(), newCAFixture(t, s), time.Now()
	leaf := certtest.Server(t, f.ca, "a.test")
	add := func(name string, change func(*domain.CertificateVersion)) (*domain.Certificate, error) {
		c := &domain.Certificate{Name: name + uuid.NewString(), Domains: []string{"a.test"}, ProviderKind: domain.ProviderKindInternal, IssuerID: &f.issuer.ID, Status: domain.StatusIssued}
		f.must(s.CreateCertificate(ctx, c))
		v := &domain.CertificateVersion{CertificateID: c.ID, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(), ProviderKind: domain.ProviderKindInternal, CreatedAt: now, NewKey: true}
		if change != nil {
			change(v)
		}
		return c, s.InsertCertificateVersion(ctx, v)
	}
	status := func(c *domain.Certificate, want domain.CertificateStatus, exposed bool) {
		t.Helper()
		got, err := s.GetCertificate(ctx, c.ID)
		f.must(err)
		if got.Status != want || got.KeyExposed != exposed {
			t.Errorf("%s: %s, exposed %v", c.Name, got.Status, got.KeyExposed)
		}
	}
	same := certtest.Server(t, f.ca, "a.test", certtest.WithKey(leaf.Key))
	fingerprint, _ := domain.LeafIdentity(leaf.PEM())
	first, err := add("first", nil)
	f.must(err)
	twin, err := add("twin", func(v *domain.CertificateVersion) { v.LeafPEM = same.PEM() })
	f.must(err)
	other, err := add("other", func(v *domain.CertificateVersion) { v.LeafPEM = certtest.Server(t, f.ca, "a.test").PEM() })
	f.must(err)
	job := func(c *domain.Certificate, target *uuid.UUID) *domain.Job {
		return &domain.Job{Kind: domain.JobCertRenew, SubjectID: c.ID, TargetID: target, MaxAttempts: 3, RunAt: now.Add(time.Hour)}
	}
	target := uuid.New()
	f.must(errors.Join(s.EnqueueJob(ctx, job(first, nil)), s.EnqueueJob(ctx, job(first, &target)), s.EnqueueJob(ctx, job(twin, nil))))

	f.must(s.MarkVersionRevoked(ctx, fingerprint, domain.RevokedSuperseded, now))
	status(first, domain.StatusRevoked, false)
	status(twin, domain.StatusIssued, false)
	f.must(s.MarkVersionRevoked(ctx, fingerprint, domain.RevokedKeyCompromise, now))
	status(first, domain.StatusRevoked, true)
	status(twin, domain.StatusIssued, true)
	status(other, domain.StatusIssued, false)
	for c, want := range map[*domain.Certificate]int{first: 1, twin: 1} { // a delivery is no matter of this
		if list, err := s.ListJobs(ctx, c.ID); err != nil || len(list) != want {
			t.Errorf("%s: %+v %v", c.Name, list, err)
		}
	}

	// Only what is meant to ends the status.
	if err := s.SetStatus(ctx, first.ID, domain.StatusIssued); !errors.Is(err, port.ErrRevoked) {
		t.Error(err)
	}
	fresh := func(reopen bool) error {
		return s.InsertCertificateVersion(ctx, &domain.CertificateVersion{CertificateID: first.ID, LeafPEM: certtest.Server(t, f.ca, "a.test").PEM(), CreatedAt: now, NewKey: true, Reopen: reopen})
	}
	if err := fresh(false); !errors.Is(err, port.ErrRevoked) {
		t.Error(err)
	}
	status(first, domain.StatusRevoked, true)
	f.must(fresh(true))
	status(first, domain.StatusIssued, false)
	f.must(s.SetStatus(ctx, twin.ID, domain.StatusRevoked))
	f.must(s.EnqueueJobReopening(ctx, job(twin, nil)))
	status(twin, domain.StatusPending, true)

	// The key is refused for every certificate, but another tenant learns nothing.
	hash := crypto.CertificateKeyHash(leaf.PEM())
	if _, err := add("late", nil); !errors.Is(err, port.ErrCompromisedKey) {
		t.Error(err)
	}
	if yes, err := s.KeyCompromised(ctx, hash); err != nil || !yes {
		t.Error(yes, err)
	}
	tenant := &domain.Tenant{Name: "t-" + uuid.NewString()}
	f.must(s.CreateTenant(ctx, tenant))
	if yes, err := s.Tenant(tenant.ID).KeyCompromised(ctx, hash); err != nil || yes {
		t.Error(yes, err)
	}
}

func TestStore_pendingRevocations(t *testing.T) { checkPendingRevocations(t, openTestDB(t)) }

// checkPendingRevocations runs against every supported database.
func checkPendingRevocations(t *testing.T, s testStore) {
	t.Helper()
	ctx, f, now := t.Context(), newCAFixture(t, s), time.Now()
	all := New(s.db, s.dialect)
	count := func() int64 {
		t.Helper()
		n, err := all.CountPendingRevocations(ctx, now)
		f.must(err)
		return n
	}
	before := count() // other checks may have left some
	issuer := func() *domain.Issuer {
		i := &domain.Issuer{Name: "v-" + uuid.NewString(), Type: domain.IssuerVaultPKI, Config: []byte("{}")}
		f.must(s.CreateIssuer(ctx, i))
		return i
	}
	old, present := issuer(), issuer()
	c := &domain.Certificate{Name: uuid.NewString(), Domains: []string{"a.test"}, ProviderKind: domain.ProviderKindInternal, IssuerID: &old.ID, Status: domain.StatusIssued}
	f.must(s.CreateCertificate(ctx, c))
	add := func(i *domain.Issuer) *domain.CertificateVersion {
		leaf := certtest.Server(t, f.ca, "a.test")
		v := &domain.CertificateVersion{CertificateID: c.ID, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(), ProviderKind: domain.ProviderKindInternal, IssuerID: &i.ID, CreatedAt: now}
		f.must(s.InsertCertificateVersion(ctx, v))
		return v
	}
	first := add(old)
	second := add(old)
	c.IssuerID = &present.ID
	f.must(s.UpdateCertificate(ctx, c))
	third := add(present)
	job := func(v *domain.CertificateVersion) *domain.Job {
		t.Helper()
		list, err := s.ListJobs(ctx, v.ID)
		f.must(err)
		if len(list) == 0 {
			return nil
		}
		return &list[0]
	}
	revoke := func(v *domain.CertificateVersion, at time.Time) error {
		_, err := s.StartRevocation(ctx, port.RevocationRequest{CertificateID: c.ID, VersionID: &v.ID, Reason: domain.RevokedSuperseded, At: at, RequestedBy: "alice"})
		return err
	}
	if v, err := s.PendingRevocation(ctx, first.ID); err != nil || v != nil {
		t.Errorf("%+v %v", v, err)
	}

	f.must(revoke(first, now))
	v, err := s.PendingRevocation(ctx, first.ID)
	f.must(err)
	if v == nil || v.IssuerID == nil || *v.IssuerID != old.ID || v.RevocationReason != domain.RevokedSuperseded || v.RevokedAt != nil || count() != before+1 {
		t.Fatalf("%+v, %d pending", v, count())
	}
	j := job(first)
	if j == nil || j.Kind != domain.JobCertRevoke || j.State != domain.JobQueued || j.RequestedBy != "alice" || j.RunAt.Sub(now).Round(time.Second) != time.Minute {
		t.Fatalf("%+v", j)
	}
	f.must(revoke(first, now.Add(time.Hour))) // by hand
	if again := job(first); again.ID != j.ID || !again.RunAt.Equal(j.RunAt) {
		t.Errorf("another job or time: %+v", again)
	}

	// The issuer is of use while there is something to revoke.
	refused := func(i *domain.Issuer, want string) {
		t.Helper()
		if err := s.DeleteIssuer(ctx, i.ID, false); !errors.Is(err, port.ErrNeedsForce) || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	refused(old, "any more: 2; revocations that it has not confirmed yet: 1")
	fingerprint, _ := domain.LeafIdentity(first.LeafPEM)
	f.must(s.MarkVersionRevoked(ctx, fingerprint, domain.RevokedSuperseded, now))
	if job(first) != nil || count() != before {
		t.Error("the job or the count was left after the CA had confirmed")
	}
	refused(old, "any more: 1; revocations that it has not confirmed yet: 0")
	if err := s.DeleteIssuer(ctx, present.ID, true); !errors.Is(err, port.ErrInUse) || errors.Is(err, port.ErrNeedsForce) {
		t.Errorf("deleted, although the certificate has it: %v", err)
	}
	f.must(s.DeleteIssuer(ctx, old.ID, true))
	if err := revoke(second, now); !errors.Is(err, port.ErrNotSupported) || job(second) != nil {
		t.Errorf("nobody can be asked: %v", err)
	}
	f.must(revoke(first, now)) // for a stolen key, nobody needs to be asked
	if job(first) != nil {
		t.Error("asks again about a version that is revoked")
	}

	// One that has expired is of no interest.
	f.must(revoke(third, now))
	if n, err := all.CountPendingRevocations(ctx, third.NotAfter); err != nil || n != 0 || count() != before+1 {
		t.Errorf("%d pending after they expired, %v", n, err)
	}
}

func TestStore_authorityNames(t *testing.T) { checkAuthorityNames(t, openTestDB(t)) }

// checkAuthorityNames runs against every supported database.
func checkAuthorityNames(t *testing.T, s testStore) {
	t.Helper()
	ctx, f := t.Context(), newCAFixture(t, s)
	const subject = "cn=same"
	var made atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			a := f.authority(nil)
			a.SubjectKey = subject
			switch err := s.CreateAuthorities(ctx, []*domain.Authority{a}, nil); {
			case err == nil:
				made.Add(1)
			case !errors.Is(err, port.ErrExists) || !strings.Contains(err.Error(), "same subject"):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := made.Load(); n != 1 {
		t.Errorf("%d CAs with one subject", n)
	}
	pending := f.authority(nil)
	pending.State, pending.CertificatePEM = domain.AuthorityPending, nil
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{pending}, nil))
	pending.SubjectKey, pending.CertificatePEM = subject, f.ca.PEM()
	if err := s.CompleteAuthority(ctx, pending); !errors.Is(err, port.ErrExists) || !strings.Contains(err.Error(), "same subject") {
		t.Errorf("completed: %v", err)
	}

	// Another tenant may use the name, but not the key, and does not learn why.
	tenant := &domain.Tenant{Name: "t-" + uuid.NewString()}
	f.must(s.CreateTenant(ctx, tenant))
	b := s.Tenant(tenant.ID)
	foreign := &caFixture{T: t, issuer: &domain.Issuer{Name: "b", Type: domain.IssuerBuiltin, Config: []byte("{}")}, ca: f.ca}
	f.must(b.CreateIssuer(ctx, foreign.issuer))
	a := foreign.authority(nil)
	a.SubjectKey = subject
	f.must(b.CreateAuthorities(ctx, []*domain.Authority{a}, nil))
	again := foreign.authority(nil)
	again.PublicKeyHash = pending.PublicKeyHash
	if err := b.CreateAuthorities(ctx, []*domain.Authority{again}, nil); !errors.Is(err, port.ErrExists) || strings.Contains(err.Error(), "tenant") || !strings.Contains(err.Error(), "cannot be used here") {
		t.Errorf("the key of another tenant's CA: %v", err)
	}
	again = f.authority(nil)
	again.PublicKeyHash = pending.PublicKeyHash
	if err := s.CreateAuthorities(ctx, []*domain.Authority{again}, nil); !errors.Is(err, port.ErrExists) || !strings.Contains(err.Error(), "a CA with this key") {
		t.Errorf("the same key twice: %v", err)
	}
}

func TestStore_revocationOrder(t *testing.T) { checkRevocationOrder(t, openTestDB(t)) }

// checkRevocationOrder forces each order of storing a version, or a signature, and deciding to revoke. The one that comes
// second starts while the first one's transaction is open, so it has to wait and must see all of it.
func checkRevocationOrder(t *testing.T, s testStore) {
	t.Helper()
	ctx, f, now := t.Context(), newCAFixture(t, s), time.Now()
	a := f.authority(nil)
	f.must(s.CreateAuthorities(ctx, []*domain.Authority{a}, nil))
	f.must(s.ActivateAuthority(ctx, f.issuer.ID, a.ID, now))
	inner := s
	// second runs what while the transaction of first is open, and returns its error.
	second := func(first func(*sqlcgen.Queries) error, what func() error) error {
		t.Helper()
		done := make(chan error, 1)
		f.must(inner.inTx(ctx, func(q *sqlcgen.Queries) error {
			if err := first(q); err != nil {
				return err
			}
			go func() { done <- what() }()
			select {
			case err := <-done:
				return fmt.Errorf("did not wait: %w", errors.Join(err, errors.ErrUnsupported))
			case <-time.After(50 * time.Millisecond):
				return nil
			}
		}))
		return <-done
	}
	for _, reason := range []domain.RevocationReason{domain.RevokedSuperseded, domain.RevokedKeyCompromise} {
		compromised := reason == domain.RevokedKeyCompromise
		leaf := certtest.Server(t, f.ca, "a.test")
		c := &domain.Certificate{Name: uuid.NewString(), Domains: []string{"a.test"}, ProviderKind: domain.ProviderKindInternal, IssuerID: &f.issuer.ID, Status: domain.StatusIssued}
		f.must(s.CreateCertificate(ctx, c))
		version := func() *domain.CertificateVersion { // all with one key
			v := certtest.Server(t, f.ca, "a.test", certtest.WithKey(leaf.Key))
			return &domain.CertificateVersion{CertificateID: c.ID, NotAfter: v.NotAfter, LeafPEM: v.PEM(), ProviderKind: domain.ProviderKindInternal, IssuerID: &f.issuer.ID, CreatedAt: now}
		}
		old, newer, late := version(), version(), version()
		f.must(s.InsertCertificateVersion(ctx, old))
		request := port.RevocationRequest{CertificateID: c.ID, Reason: reason, At: now}

		insert, err := inner.prepareVersion(ctx, newer)
		f.must(err)
		var r *domain.Revocation
		f.must(second(func(q *sqlcgen.Queries) error { return errors.Join(inner.lockTenant(ctx, q), insert(q)) }, func() (err error) {
			r, err = s.StartRevocation(ctx, request)
			return err
		}))
		ids := func(list []domain.CertificateVersion) (out []uuid.UUID) {
			for _, v := range list {
				out = append(out, v.ID)
			}
			return out
		}
		revoke, valid := []uuid.UUID{newer.ID}, []uuid.UUID{old.ID}
		if compromised {
			revoke, valid = append(revoke, old.ID), nil
		}
		if got := r.Certificates[0]; r.Version.ID != newer.ID || !slices.Equal(ids(got.Revoke), revoke) || !slices.Equal(ids(got.StillValid), valid) {
			t.Errorf("%s: a version stored just before was missed: %+v", reason, got)
		}

		// Reopened, so that only the order counts.
		f.must(s.EnqueueJobReopening(ctx, &domain.Job{Kind: domain.JobCertRenew, SubjectID: c.ID, MaxAttempts: 1, RunAt: now}))
		err = second(func(q *sqlcgen.Queries) error { _, err := inner.startRevocation(ctx, q, request); return err },
			func() error { return s.InsertCertificateVersion(ctx, late) })
		if !errors.Is(err, port.ErrRevoked) {
			t.Errorf("%s: stored after the decision: %v", reason, err)
		}
		if got, err := s.GetCertificate(ctx, c.ID); err != nil || got.Status != domain.StatusRevoked {
			t.Errorf("%+v %v", got, err)
		}

		// A CA that signs at that moment: either the record is part of the answer, or there is no certificate.
		signed := issuedBy(a)
		signed.PublicKeyHash, signed.CertificateID, signed.Fingerprint = old.PublicKeyHash, &c.ID, uuid.NewString()
		err = second(func(q *sqlcgen.Queries) error { _, err := inner.startRevocation(ctx, q, request); return err },
			func() error { return s.RecordIssued(ctx, signed) })
		if errors.Is(err, port.ErrCompromisedKey) != compromised || err != nil && !compromised {
			t.Errorf("%s: recorded after the decision: %v", reason, err)
		}
	}

	// The record comes first.
	fresh := certtest.Server(t, f.ca, "a.test")
	hash := crypto.CertificateKeyHash(fresh.PEM())
	c := uuid.New()
	first, unstored := issuedBy(a), issuedBy(a)
	first.PublicKeyHash, first.CertificateID, first.Fingerprint = hash, &c, uuid.NewString()
	unstored.PublicKeyHash, unstored.CertificateID, unstored.Fingerprint = hash, &c, uuid.NewString()
	f.must(s.RecordIssued(ctx, first))
	var r *domain.Revocation
	f.must(second(func(q *sqlcgen.Queries) error {
		return errors.Join(inner.recordIssued(ctx, q, unstored), inner.lockTenant(ctx, q))
	}, func() (err error) {
		r, err = s.StartRevocation(ctx, port.RevocationRequest{Issued: first, Reason: domain.RevokedKeyCompromise, At: now})
		return err
	}))
	if len(r.Issued) != 2 {
		t.Errorf("%+v", r.Issued)
	}

	// Revoked by its serial number while its version is on the way.
	owner := &domain.Certificate{Name: uuid.NewString(), Domains: []string{"a.test"}, ProviderKind: domain.ProviderKindInternal, IssuerID: &f.issuer.ID, Status: domain.StatusIssued}
	f.must(s.CreateCertificate(ctx, owner))
	way := certtest.Server(t, f.ca, "a.test")
	v := &domain.CertificateVersion{CertificateID: owner.ID, NotAfter: way.NotAfter, LeafPEM: way.PEM(), ProviderKind: domain.ProviderKindInternal}
	record := issuedBy(a)
	record.PublicKeyHash, record.CertificateID = crypto.CertificateKeyHash(way.PEM()), &owner.ID
	record.Fingerprint, _ = domain.LeafIdentity(way.PEM())
	f.must(s.RecordIssued(ctx, record))
	err := second(func(q *sqlcgen.Queries) error {
		_, err := inner.revokeIssued(ctx, q, a.ID, record.Serial, domain.RevokedSuperseded, now)
		return err
	}, func() error { return s.InsertCertificateVersion(ctx, v) })
	if !errors.Is(err, port.ErrRevoked) {
		t.Errorf("stored although its CA had revoked it: %v", err)
	}
}
