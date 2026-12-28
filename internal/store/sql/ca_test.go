package sqlstore

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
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
		ID: uuid.New(), IssuerID: f.issuer.ID, State: domain.AuthorityReady, PublicKeyHash: uuid.NewString(), PrivateKeyPEM: []byte("key"), CRLID: uuid.NewString(),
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
	if err := s.DeleteIssuer(ctx, f.issuer.ID); !errors.Is(err, port.ErrInUse) || !strings.Contains(err.Error(), "CAs") {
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
	f.must(s.DeleteAuthority(ctx, f.issuer.ID, second.ID, false, now))
	f.must(s.DeleteAuthority(ctx, f.issuer.ID, third.ID, true, now))
	if got := states(); got != "gone gone gone" {
		t.Error(got)
	}
	f.must(s.DeleteIssuer(ctx, f.issuer.ID))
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
				_, err := r.db.Exec(r.db.Rebind("INSERT INTO ca_issued (tenant_id, authority_id, serial, fingerprint, certificate_id, names_json, not_before, not_after, created_at) VALUES (?, ?, ?, '', '', '[]', 0, ?, 0)"),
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
