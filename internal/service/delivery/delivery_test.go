package delivery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
	"github.com/cert-herder/cert-herder/internal/vaultlogin"
)

// fakeVault follows the rules of storage.VaultKV. All destinations share it.
type fakeVault struct {
	mu      sync.Mutex
	entries map[string]entry
	calls   []time.Time // that reached the server
	writes  int
	logins  []time.Time // that were refused
	opened  int
	// fail, if set, decides about a delivery or inspection before the entry is looked at.
	fail func(path string) error
	// during runs in the middle of a delivery.
	during func()
	// refuse decides about logins. Without it none are needed.
	refuse func(login) bool
	roles  map[string]*role
	locked bool // Vault would have locked a role
	// slow says how long a server takes before it answers 504.
	slow func(login) time.Duration
	// loginTime is how long a login takes.
	loginTime time.Duration
	// lost means that logins are carried out, but their answers do not arrive in time.
	lost bool
	// answers says how long the answer to a login is on its way.
	answers func(login) time.Duration
	// takes says how long a server needs for an answer.
	takes func(login) time.Duration
	// healthy is what the server says about itself.
	healthy bool
	// hangs names a mount that does not answer.
	hangs string
}

type entry struct {
	fingerprint string
	sequence    int64
	revision    int
	key         bool
}

// fakeClient logs in through the gate, as vaultclient does, and keeps its token.
type fakeClient struct {
	*fakeVault
	login    login
	gate     loginGate
	loggedIn bool
}

// role counts refused logins as Vault does.
type role struct {
	refused int
	last    time.Time
}

func (f *fakeVault) open(l login, gate loginGate) (connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened++
	return &fakeClient{fakeVault: f, login: l, gate: gate}, nil
}

func (c *fakeClient) Destination(mount string) (port.Destination, error) {
	return fakeMount{c, mount}, nil
}

func (c *fakeClient) Down(context.Context) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.healthy
}

type fakeMount struct {
	*fakeClient
	mount string
}

// logIn is called and returns with the lock held.
func (c *fakeClient) logIn() error {
	c.mu.Unlock()
	done, err := c.gate(context.Background())
	c.mu.Lock()
	if err != nil {
		return err
	}
	if c.loginTime > 0 {
		c.mu.Unlock()
		time.Sleep(c.loginTime)
		c.mu.Lock()
	}
	if c.roles == nil {
		c.roles = map[string]*role{}
	}
	r := c.roles[c.login.RoleID]
	if r == nil {
		r = &role{}
		c.roles[c.login.RoleID] = r
	}
	if time.Since(r.last) >= 15*time.Minute {
		r.refused = 0
	}
	if c.refuse(c.login) {
		r.refused++
		r.last = time.Now()
		c.locked = c.locked || r.refused >= 5
		c.logins = append(c.logins, r.last)
		err = fmt.Errorf("%w: invalid role or secret ID", vaultclient.ErrLogin)
	} else {
		r.refused = 0
		c.loggedIn = true
	}
	if c.lost {
		c.loggedIn = false
		err = fmt.Errorf("vault request: %w", context.DeadlineExceeded)
	}
	var late time.Duration
	if c.answers != nil {
		late = c.answers(c.login)
	}
	c.mu.Unlock()
	time.Sleep(late)
	if errors.Is(err, context.DeadlineExceeded) {
		time.Sleep(30 * time.Second)
	}
	done(err)
	c.mu.Lock()
	return err
}

func (c fakeMount) ask(ctx context.Context, path string) error {
	if c.refuse != nil && !c.loggedIn {
		if err := c.logIn(); err != nil {
			return err
		}
	}
	c.calls = append(c.calls, time.Now())
	if c.slow != nil || c.hangs != "" {
		var d time.Duration
		if c.slow != nil {
			d = c.slow(c.login)
		}
		if c.mount == c.hangs && c.hangs != "" {
			d = 30 * time.Second
		}
		if d > 0 {
			c.mu.Unlock()
			var err error
			select {
			case <-time.After(d):
				err = &vaultclient.Error{Status: 504, Method: "GET", Path: path}
			case <-ctx.Done():
				err = fmt.Errorf("vault request: %w", ctx.Err())
			}
			c.mu.Lock()
			return err
		}
	}
	if c.takes != nil {
		d := c.takes(c.login)
		c.mu.Unlock()
		time.Sleep(d)
		c.mu.Lock()
	}
	if c.fail == nil {
		return nil
	}
	return c.fail(path)
}

// refuseAll makes every login fail from now on, and ends those there are.
func (f *fakeVault) refuseAll(all bool) {
	f.refuse = func(login) bool { return all }
}

func (c fakeMount) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
	c.mu.Lock()
	during := c.during
	c.mu.Unlock()
	if during != nil {
		during()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ask(ctx, req.Path); err != nil {
		return port.DeliveryState{}, err
	}
	want := entry{req.Fingerprint, req.Sequence, 0, len(req.Certificate.PrivateKeyPEM) > 0}
	held, ok := c.entries[req.Path]
	want.revision = held.revision
	if ok && held == want {
		return port.DeliveryState{Fingerprint: held.fingerprint, Revision: fmt.Sprint(held.revision)}, nil
	}
	if held.sequence > req.Sequence {
		return port.DeliveryState{}, storage.ErrSuperseded
	}
	want.revision++
	c.entries[req.Path] = want
	c.writes++
	return port.DeliveryState{Fingerprint: want.fingerprint, Revision: fmt.Sprint(want.revision), Written: true}, nil
}

func (c fakeMount) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ask(ctx, path); err != nil {
		return port.DeliveryState{}, err
	}
	held, ok := c.entries[path]
	if !ok {
		return port.DeliveryState{}, nil
	}
	return port.DeliveryState{Fingerprint: held.fingerprint, Revision: fmt.Sprint(held.revision)}, nil
}

func (f *fakeVault) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// tamper replaces the certificate at path, as another writer would.
func (f *fakeVault) tamper(path string) {
	f.set(func() {
		e := f.entries[path]
		e.fingerprint = "someone else's"
		e.revision++
		f.entries[path] = e
	})
}

type fixture struct {
	t     *testing.T
	ctx   context.Context
	store *sqlstore.Store
	st    port.TenantStore
	vault *fakeVault
	svc   *Service
	dest  *domain.Destination
	stop  func()
	// interval replaces that of the reconciler in tests that pass through days.
	interval time.Duration
}

// run gives the test its own time, in which days pass at once.
func run(t *testing.T, test func(f *fixture)) {
	t.Helper()
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		sqltest.Migrate(t, db, sqlstore.Migrate)
		f := &fixture{t: t, ctx: t.Context(), store: sqlstore.New(db, "sqlite"), vault: &fakeVault{entries: map[string]entry{}}}
		f.st = f.store.Tenant(domain.DefaultTenant)
		f.dest = &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
		f.must(f.st.CreateDestination(f.ctx, f.dest))
		f.start()
		defer func() { f.stop() }()
		test(f)
	})
}

// slowly makes the reconciler run less often, for tests that pass through hours or days.
func (f *fixture) slowly(interval time.Duration) {
	f.stop()
	f.interval = interval
	f.start()
}

// punctual wakes the worker exactly when a job is due. So the worker need not look often, which would take most
// of the time of tests that pass through days.
type punctual struct {
	*sqlstore.Store
	wake func()
}

func (p punctual) at(j *domain.Job) {
	if j.State == domain.JobQueued {
		time.AfterFunc(time.Until(j.RunAt)+time.Millisecond, p.wake)
	}
}

func (p punctual) ClaimJob(ctx context.Context, c port.JobClaim) (*domain.Job, error) {
	if !c.Delivery {
		return nil, nil // there are none
	}
	return p.Store.ClaimJob(ctx, c)
}

func (p punctual) ReleaseJob(ctx context.Context, j *domain.Job) (bool, error) {
	defer p.at(j)
	return p.Store.ReleaseJob(ctx, j)
}

func (p punctual) Tenant(id domain.TenantID) port.TenantStore {
	return punctualTenant{p.Store.Tenant(id), p}
}

type punctualTenant struct {
	port.TenantStore
	p punctual
}

func (t punctualTenant) EnqueueJob(ctx context.Context, j *domain.Job) error {
	defer t.p.at(j)
	return t.TenantStore.EnqueueJob(ctx, j)
}

func (t punctualTenant) EnqueueJobIfNone(ctx context.Context, j *domain.Job) (bool, error) {
	defer t.p.at(j)
	return t.TenantStore.EnqueueJobIfNone(ctx, j)
}

// start begins a new process.
func (f *fixture) start() {
	var svc *Service
	store := punctual{f.store, func() { svc.Wake() }}
	svc = New(store, &audit.Logger{Repo: f.store}, clock.Real{}, true)
	f.svc = svc
	svc.clients.open = func(tenant domain.TenantID, l login) (connection, error) { return f.vault.open(l, svc.gate(tenant, l)) }
	if f.interval != 0 {
		f.svc.Interval = f.interval
	}
	w := jobs.NewWorker(store, f.svc.JobHandlers())
	w.Held, w.Poll = f.svc.Held, f.svc.Interval
	f.svc.Wake = w.Wake
	ctx, cancel := context.WithCancel(f.ctx)
	var wg sync.WaitGroup
	wg.Go(func() { w.Run(ctx) })
	wg.Go(func() { svc.Run(ctx) })
	f.stop = func() { cancel(); wg.Wait() }
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) certificate(name string) *domain.Certificate {
	f.t.Helper()
	c := &domain.Certificate{
		Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{name}, Status: domain.StatusIssued,
		Destinations: []domain.CertificateDestination{{ID: f.dest.ID, Path: name}},
	}
	f.must(f.st.CreateCertificate(f.ctx, c))
	return c
}

// version stores a new version and gives the hint.
func (f *fixture) version(c *domain.Certificate) *domain.CertificateVersion {
	f.t.Helper()
	v := f.unannounced(c)
	f.must(f.svc.VersionStored(f.ctx, domain.DefaultTenant, c.ID))
	return v
}

func (f *fixture) unannounced(c *domain.Certificate) *domain.CertificateVersion {
	f.t.Helper()
	v := newVersion(f.t, c)
	f.must(f.st.InsertCertificateVersion(f.ctx, v))
	return v
}

func newVersion(t *testing.T, c *domain.Certificate) *domain.CertificateVersion {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tpl := &x509.Certificate{SerialNumber: serial, DNSNames: c.Domains, NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &domain.CertificateVersion{
		CertificateID: c.ID, NotBefore: tpl.NotBefore, NotAfter: tpl.NotAfter,
		LeafPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), PrivateKeyPEM: []byte("the key"),
	}
}

func (f *fixture) wait(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// current returns the state of the certificate's current version at its only destination.
func (f *fixture) current(c *domain.Certificate) Status {
	f.t.Helper()
	list, err := List(f.ctx, f.st, c.ID, time.Now())
	f.must(err)
	if len(list) == 0 || !list[0].Current {
		f.t.Fatalf("no current delivery in %+v", list)
	}
	return list[0]
}

func (f *fixture) want(c *domain.Certificate, state domain.DeliveryState, text string) {
	f.t.Helper()
	got := f.current(c)
	if got.State != state || (text == "") != (got.LastError == "") || !strings.Contains(got.LastError, text) {
		f.t.Fatalf("got %s %q, want %s %q", got.State, got.LastError, state, text)
	}
	sum, err := f.st.DeliverySummaries(f.ctx, &c.ID)
	if err != nil || len(sum) != 1 || sum[0].State != state {
		f.t.Fatalf("summary %+v %v, want %s", sum, err, state)
	}
}

func (f *fixture) wantEntry(path string, v *domain.CertificateVersion) {
	f.t.Helper()
	f.vault.mu.Lock()
	defer f.vault.mu.Unlock()
	if got := f.vault.entries[path]; got.fingerprint != v.Fingerprint || got.sequence != v.Sequence || got.key != v.HasPrivateKey {
		f.t.Fatalf("entry %+v, want version %d", got, v.Sequence)
	}
}

func TestDeliverAndRenew(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		c := f.certificate("a.test")
		f.want(c, domain.DeliveryPending, "")
		v1 := f.version(c)
		synctest.Wait()
		f.wantEntry("a.test", v1)
		f.want(c, domain.DeliveryDelivered, "")

		f.wait(25 * time.Hour)
		if n := len(f.vault.calls); n < 4 || n > 8 {
			t.Errorf("%d calls in a day, want the delivery and a check every 6 hours", n)
		}
		v2 := f.version(c)
		synctest.Wait()
		f.wantEntry("a.test", v2)
		list, err := List(f.ctx, f.st, c.ID, time.Now())
		f.must(err)
		if len(list) != 2 || list[0].Sequence != 2 || list[0].State != domain.DeliveryDelivered || list[0].Revision != "2" ||
			list[1].Current || list[1].State != domain.DeliverySuperseded {
			t.Fatalf("got %+v", list)
		}
		if f.vault.opened > 5 {
			t.Errorf("%d clients", f.vault.opened)
		}
		events, err := f.store.ListRecent(f.ctx, domain.DefaultTenant, 10)
		if err != nil || len(events) != 2 || events[0].Details["version_id"] != v2.ID.String() || strings.Contains(fmt.Sprint(events), "the key") {
			t.Fatalf("audit %+v %v", events, err)
		}
		// Checks do not crowd out the other jobs.
		if list, err := f.st.ListJobs(f.ctx, c.ID); err != nil || len(list) > 3 {
			t.Errorf("%d jobs %v", len(list), err)
		}
	})
}

func TestWithoutHint(t *testing.T) {
	run(t, func(f *fixture) {
		other := &domain.Tenant{Name: "other"}
		f.must(f.store.CreateTenant(f.ctx, other))
		var certs []*domain.Certificate
		var versions []*domain.CertificateVersion
		for i := range 3 {
			c := f.certificate(fmt.Sprint(i, ".test"))
			certs, versions = append(certs, c), append(versions, f.unannounced(c))
		}
		f.st = f.store.Tenant(other.ID)
		f.dest = &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
		f.must(f.st.CreateDestination(f.ctx, f.dest))
		c := f.certificate("other.test")
		v := f.unannounced(c)
		f.wait(DefaultInterval)
		f.want(c, domain.DeliveryDelivered, "")
		f.wantEntry("other.test", v)
		f.st = f.store.Tenant(domain.DefaultTenant)
		for i, c := range certs {
			f.want(c, domain.DeliveryDelivered, "")
			f.wantEntry(c.Name, versions[i])
		}
	})
}

func TestReplicasDeliverOnce(t *testing.T) {
	run(t, func(f *fixture) {
		first := f.stop
		f.start()
		second := f.stop
		f.stop = func() { first(); second() }
		for i := range 30 {
			f.unannounced(f.certificate(fmt.Sprint(i, ".test")))
		}
		f.wait(2 * DefaultInterval)
		if f.vault.writes != 30 || len(f.vault.calls) != 30 {
			t.Fatalf("%d writes and %d calls", f.vault.writes, len(f.vault.calls))
		}
	})
}

func TestNewVersionDuringDelivery(t *testing.T) {
	run(t, func(f *fixture) {
		c := f.certificate("a.test")
		var v2 *domain.CertificateVersion
		var once sync.Once
		f.vault.during = func() { once.Do(func() { v2 = f.version(c) }) }
		f.version(c)
		synctest.Wait()
		f.wantEntry("a.test", v2)
		f.want(c, domain.DeliveryDelivered, "")

		// A slow job must not record a late refusal as a failure of the newer version.
		once = sync.Once{}
		f.vault.during = func() {
			once.Do(func() {
				v := f.version(c)
				f.vault.set(func() { f.vault.entries["a.test"] = entry{v.Fingerprint, v.Sequence, 9, true} })
			})
		}
		f.version(c)
		synctest.Wait()
		f.want(c, domain.DeliveryDelivered, "")
		list, err := List(f.ctx, f.st, c.ID, time.Now())
		f.must(err)
		for _, d := range list[1:] {
			if d.State != domain.DeliverySuperseded {
				t.Errorf("version %d is %s", d.Sequence, d.State)
			}
		}
	})
}

func TestRejected(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		c := f.certificate("a.test")
		f.vault.fail = func(string) error { return fmt.Errorf("permission denied: %w", port.ErrRejected) }
		want := func(what string, calls int) {
			t.Helper()
			f.wait(7 * time.Hour)
			f.want(c, domain.DeliveryFailed, "permission denied")
			if got := f.current(c); strings.Contains(got.LastError, "rejected") || got.NextAttemptAt != nil {
				t.Errorf("%s: %+v", what, got)
			}
			if len(f.vault.calls) != calls {
				t.Fatalf("%s: %d calls, want %d", what, len(f.vault.calls), calls)
			}
		}
		f.version(c)
		want("first version", 1)
		f.must(f.svc.VersionStored(f.ctx, domain.DefaultTenant, c.ID))
		want("hint without a change", 1)
		f.version(c)
		want("new version", 2)
		c.Destinations[0].Path = "b.test"
		f.must(f.st.UpdateCertificate(f.ctx, c))
		want("new path", 3)
		f.must(f.st.UpdateDestination(f.ctx, f.dest))
		want("new settings", 4)
		f.must(f.svc.DeliverNow(f.ctx, domain.DefaultTenant, c.ID))
		want("asked to", 5)

		// Changed settings count at once, even right after a refusal.
		f.must(f.svc.DeliverNow(f.ctx, domain.DefaultTenant, c.ID))
		synctest.Wait()
		f.vault.set(func() { f.vault.fail = nil })
		f.must(f.st.UpdateDestination(f.ctx, f.dest))
		f.svc.DestinationChanged()
		synctest.Wait()
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestNewerEntryAtDestination(t *testing.T) {
	run(t, func(f *fixture) {
		c := f.certificate("a.test")
		f.vault.entries["a.test"] = entry{"from before the restore", 7, 3, true}
		f.version(c)
		synctest.Wait()
		f.want(c, domain.DeliveryFailed, "newer version")
	})
}

func TestLoginRefused(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.refuseAll(true)
		var certs []*domain.Certificate
		for i := range 6 {
			c := f.certificate(fmt.Sprint(i, ".test"))
			certs = append(certs, c)
			f.version(c)
		}
		// Restarts at awkward moments do not lead to more attempts.
		for _, d := range []time.Duration{time.Second, time.Minute, 5 * time.Minute, time.Hour, 2 * time.Hour} {
			f.wait(d)
			f.stop()
			f.start()
			for _, c := range certs {
				f.want(c, domain.DeliveryPending, "vault login failed")
				if f.current(c).NextAttemptAt == nil {
					t.Fatal("no next attempt")
				}
			}
			f.must(f.svc.DeliverNow(f.ctx, domain.DefaultTenant, certs[0].ID))
		}
		logins := f.vault.logins
		if len(logins) < 10 {
			t.Errorf("only %d attempts in three hours", len(logins))
		}
		for i := range logins {
			if i+4 < len(logins) && logins[i+4].Sub(logins[i]) < 15*time.Minute {
				t.Errorf("Vault would have locked the role: %v", logins[i:i+5])
			}
			if i > 3 && logins[i].Sub(logins[i-1]) < 15*time.Minute {
				t.Errorf("attempt %d came after %v", i, logins[i].Sub(logins[i-1]))
			}
		}

		// The role is repaired.
		f.vault.set(func() { f.vault.refuseAll(false) })
		f.wait(loginRetry + 3*time.Minute)
		for _, c := range certs {
			f.want(c, domain.DeliveryDelivered, "")
		}

		// New settings are tried at once.
		f.vault.set(func() { f.vault.refuseAll(true) })
		f.stop()
		f.start() // without the token
		for _, c := range certs {
			f.version(c)
		}
		f.wait(10 * time.Minute)
		f.want(certs[3], domain.DeliveryPending, "vault login failed: invalid role")
		f.vault.set(func() { f.vault.refuseAll(false) })
		f.must(f.st.UpdateDestination(f.ctx, f.dest))
		f.svc.DestinationChanged()
		f.wait(time.Second) // two workers may log in, and one of them has to wait for the other
		for _, c := range certs {
			f.want(c, domain.DeliveryDelivered, "")
		}

		// The next change is wrong again.
		f.vault.set(func() { f.vault.refuseAll(true); f.vault.logins = nil })
		f.stop()
		f.start()
		f.must(f.st.UpdateDestination(f.ctx, f.dest))
		f.svc.DestinationChanged()
		f.wait(10 * time.Minute)
		if n := len(f.vault.logins); n != 3 {
			t.Errorf("%d attempts in ten minutes, want 3", n)
		}
		if f.vault.locked {
			t.Error("Vault would have locked the role")
		}
	})
}

// Three refusals leave one attempt. Those who come while it is being made must wait for its result, and not
// hold back their deliveries as if it had been refused.
func TestLoginUnderway(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.refuseAll(true)
		var certs []*domain.Certificate
		for i := range 8 {
			c := f.certificate(fmt.Sprint(i, ".test"))
			certs = append(certs, c)
			f.version(c)
		}
		first := f.stop
		f.start()
		second := f.stop
		f.stop = func() { first(); second() }
		f.wait(10 * time.Minute)
		if n := len(f.vault.logins); n != 3 {
			t.Fatalf("%d refusals", n)
		}
		f.vault.set(func() { f.vault.refuseAll(false); f.vault.loginTime = 2 * time.Second })
		f.change(f.dest)
		f.wait(7 * time.Second)
		for _, c := range certs {
			f.want(c, domain.DeliveryDelivered, "")
		}
	})
}

// When a held login works again, the deliveries that waited for it go on at once.
func TestLoginWorksAgain(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		f.vault.refuseAll(true)
		c := f.certificate("a.test")
		f.version(c)
		f.wait(time.Second)
		f.want(c, domain.DeliveryPending, "vault login failed")
		f.vault.set(func() { f.vault.refuseAll(false) })
		f.wait(vaultlogin.FirstRetry)
		f.svc.Wake()
		f.wait(3 * time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestOutage(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		f.vault.fail = func(string) error { return errors.New("Vault is sealed") }
		c := f.certificate("a.test")
		v := f.version(c)
		f.wait(time.Hour)
		if n := len(f.vault.calls); n < 5 || n > 8 {
			t.Errorf("%d attempts in the first hour", n)
		}
		f.want(c, domain.DeliveryPending, "Vault is sealed")
		if counts, err := f.store.CountDeliveries(f.ctx); err != nil || len(counts) != 1 || !counts[0].Retrying || counts[0].Total != 1 {
			t.Errorf("counts %+v %v", counts, err)
		}
		f.wait(24 * time.Hour)
		f.stop()
		f.start()
		f.vault.set(func() { f.vault.fail = nil })
		f.wait(time.Hour)
		f.want(c, domain.DeliveryDelivered, "")
		f.wantEntry("a.test", v)

		// What was delivered counts as delivered while nobody can look.
		f.vault.set(func() { f.vault.fail = func(string) error { return errors.New("Vault is sealed") } })
		f.wait(8 * time.Hour)
		f.want(c, domain.DeliveryDelivered, "Vault is sealed")
	})
}

// Connections to a dead server can take long to fail, so its certificates must not each try one.
func TestUnreachableServerIsLeftAlone(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.fail = func(string) error {
			return fmt.Errorf("vault request: %w", &url.Error{Op: "Get", URL: "https://vault.test", Err: errors.New("i/o timeout")})
		}
		for i := range 30 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		synctest.Wait()
		if n := len(f.vault.calls); n > 8 {
			t.Errorf("%d connections", n)
		}
		f.vault.set(func() { f.vault.fail = nil })
		f.wait(3 * time.Minute)
		if f.vault.writes != 30 {
			t.Errorf("%d of 30 delivered", f.vault.writes)
		}
	})
}

func TestDrift(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		c := f.certificate("a.test")
		v := f.version(c)
		synctest.Wait()
		f.vault.set(func() { delete(f.vault.entries, "a.test") })
		f.wait(checkInterval + 40*time.Minute)
		f.wantEntry("a.test", v)
		f.want(c, domain.DeliveryDelivered, "written again")
		f.wait(repairInterval + checkInterval + time.Hour)
		f.want(c, domain.DeliveryDelivered, "")

		// A change that leaves the certificate alone is repaired too.
		f.vault.set(func() {
			e := f.vault.entries["a.test"]
			e.sequence, e.revision = 0, e.revision+1
			f.vault.entries["a.test"] = e
		})
		f.wait(checkInterval + 40*time.Minute)
		f.wantEntry("a.test", v)

		// Another writer who never gives up.
		f.wait(repairInterval + checkInterval + time.Hour)
		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Hour):
					f.vault.tamper("a.test")
				}
			}
		}()
		writes := f.vault.writes
		drifted := 0
		for range 2 * 24 {
			f.wait(time.Hour)
			if f.current(c).State == domain.DeliveryDrifted {
				drifted++
			}
		}
		close(stop)
		if n := f.vault.writes - writes; n < 1 || n > 3 {
			t.Errorf("%d repairs in two days", n)
		}
		if drifted < 24 {
			t.Errorf("shown as drifted for only %d of 48 hours", drifted)
		}
		f.version(c)
		synctest.Wait()
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestCheckIsRejected(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		c := f.certificate("a.test")
		v := f.version(c)
		synctest.Wait()
		deny := func(on bool) {
			f.vault.set(func() {
				f.vault.fail = nil
				if on {
					f.vault.fail = func(string) error { return fmt.Errorf("permission denied: %w", port.ErrRejected) }
				}
			})
		}
		deny(true)
		f.wait(checkInterval + 40*time.Minute)
		f.want(c, domain.DeliveryFailed, "permission denied")
		if got := f.current(c); got.NextAttemptAt == nil {
			t.Error("it does not say that it will look again")
		}
		f.wait(checkInterval + 40*time.Minute)
		f.want(c, domain.DeliveryFailed, "permission denied")
		deny(false)
		f.wait(checkInterval + 40*time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		if f.vault.writes != 1 {
			t.Errorf("%d writes", f.vault.writes)
		}

		// The entry changed in the meantime.
		deny(true)
		f.wait(checkInterval + 40*time.Minute)
		f.vault.tamper("a.test")
		deny(false)
		f.wait(checkInterval + 40*time.Minute)
		f.wantEntry("a.test", v)
		f.want(c, domain.DeliveryDelivered, "written again")
	})
}

func TestVersionWithoutKey(t *testing.T) {
	run(t, func(f *fixture) {
		c := f.certificate("a.test")
		v := newVersion(t, c)
		v.PrivateKeyPEM = nil
		f.must(f.st.InsertCertificateVersion(f.ctx, v))
		f.wait(DefaultInterval)
		f.wantEntry("a.test", v)
		if got := f.current(c); got.State != domain.DeliveryDelivered || got.HasPrivateKey {
			t.Errorf("got %+v", got)
		}
	})
}

func TestNothingToDeliver(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(10 * time.Minute)
		c := f.certificate("a.test")
		f.must(f.svc.VersionStored(f.ctx, domain.DefaultTenant, c.ID))
		if err := f.svc.DeliverNow(f.ctx, domain.DefaultTenant, c.ID); !errors.Is(err, ErrNothingToDeliver) {
			t.Errorf("without a version: %v", err)
		}
		f.unannounced(c)
		if err := f.svc.DeliverNow(f.ctx, "other", c.ID); !errors.Is(err, ErrNothingToDeliver) {
			t.Errorf("other tenant: %v", err)
		}
		c.Destinations = nil
		f.must(f.st.UpdateCertificate(f.ctx, c))
		if err := f.svc.DeliverNow(f.ctx, domain.DefaultTenant, c.ID); !errors.Is(err, ErrNothingToDeliver) {
			t.Errorf("without a destination: %v", err)
		}
		f.wait(time.Hour)
		if len(f.vault.calls) != 0 {
			t.Errorf("%d calls", len(f.vault.calls))
		}
	})
}

// A job that breaks down is tried again, but not in a tight loop.
func TestPanic(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(time.Minute)
		n := 0
		f.vault.during = func() { f.vault.set(func() { n++ }); panic("bug") }
		c := f.certificate("a.test")
		f.unannounced(c)
		f.wait(30 * time.Minute)
		f.vault.set(func() { f.vault.during = nil })
		if n < 5 || n > 16 {
			t.Errorf("%d attempts in half an hour", n)
		}
		f.wait(5 * time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestErrorText(t *testing.T) {
	for in, want := range map[string]string{
		"-----BEGIN PRIVATE KEY----- x": "cannot be shown", "a\x00b\xff": "ab", strings.Repeat("x", 5000): "xxx", "no: rejected": "no",
	} {
		if got := errorText(errors.New(in)); !strings.Contains(got, want) || len(got) > maxErrorLen || strings.Contains(got, "BEGIN") || strings.Contains(got, "rejected") {
			t.Errorf("got %q", got)
		}
	}
}

func TestClientsAreSharedAndDropped(t *testing.T) {
	v := &fakeVault{}
	now := time.Now()
	c := clients{open: func(_ domain.TenantID, l login) (connection, error) { return v.open(l, nil) }, now: func() time.Time { return now }}
	get := func(want int, tenant domain.TenantID, address, secret string) {
		t.Helper()
		if _, err := c.get(tenant, appRole(address, "r", secret)); err != nil || v.opened != want {
			t.Fatalf("%d clients, want %d; %v", v.opened, want, err)
		}
	}
	get(1, "t", "https://vault.test", "s")
	get(1, "t", "https://VAULT.test:443/", "s")
	get(2, "t", "https://vault.test", "new")
	get(3, "other", "https://vault.test", "s")
	now = now.Add(clientIdle)
	c.prune()
	get(3, "t", "https://vault.test", "s")
	now = now.Add(clientIdle + 1)
	c.prune()
	if len(c.list) != 0 || len(c.servers) != 0 {
		t.Error("an unused client is kept")
	}
}

func appRole(address, role, secret string) *domain.Destination {
	return &domain.Destination{
		ID: uuid.New(), Name: uuid.NewString(), Type: domain.DestinationVaultKV, Secrets: domain.Secrets{domain.SecretVaultSecretID: secret},
		Config: []byte(`{"address":"` + address + `","mount":"kv","auth":{"method":"approle","role_id":"` + role + `"}}`),
	}
}

// at creates a certificate with a version at a new destination.
func (f *fixture) at(d *domain.Destination) *domain.Certificate {
	f.t.Helper()
	d.ID = uuid.Nil
	f.must(f.st.CreateDestination(f.ctx, d))
	f.dest = d
	c := f.certificate(d.ID.String())
	f.version(c)
	return c
}

func (f *fixture) loginError(d *domain.Destination) string {
	f.t.Helper()
	text, err := LoginErrors(f.ctx, f.st)
	f.must(err)
	return text(d)
}

func (f *fixture) change(d *domain.Destination) {
	f.t.Helper()
	f.must(f.st.UpdateDestination(f.ctx, d))
	f.svc.DestinationChanged()
}

// A correction must not wait for the next attempt of what failed before.
func TestCorrectedDestinationIsTriedAtOnce(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.fail = func(string) error { return &vaultclient.Error{Status: 503} }
		c := f.certificate("a.test")
		f.version(c)
		f.wait(time.Hour)
		f.want(c, domain.DeliveryPending, "503")
		f.vault.set(func() { f.vault.fail = nil })
		f.change(f.dest)
		f.wait(time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

// The same while an attempt with the old settings is still running, and at a replica that did not serve the
// change and has just found the server down.
func TestCorrectedDuringAnAttempt(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.slow = func(login) time.Duration { return 4 * time.Second }
		c := f.certificate("a.test")
		f.version(c)
		f.wait(time.Second)
		f.vault.set(func() { f.vault.slow = nil })
		f.change(f.dest)
		f.wait(4 * time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestCorrectedAtAnotherReplica(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.fail = func(string) error { return &vaultclient.Error{Status: 503} }
		c := f.certificate("a.test")
		f.version(c)
		f.wait(time.Second)
		f.want(c, domain.DeliveryPending, "503")
		f.vault.set(func() { f.vault.fail = nil })
		f.must(f.st.UpdateDestination(f.ctx, f.dest)) // without a word to this one
		f.svc.Wake()                                  // instead of its next look
		f.wait(time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestDestinationsShareARole(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		const url = "https://vault.test"
		f.vault.refuse = func(l login) bool { return l.Secret != "good" }
		dests := []*domain.Destination{appRole(url, "r", "bad"), appRole(url+"/", "r", "bad"), appRole(url, "r", "bad"), appRole(url, "r", "worse")}
		var certs []*domain.Certificate
		for _, d := range dests {
			certs = append(certs, f.at(d))
		}
		// A second replica shares the count.
		first := f.stop
		f.start()
		second := f.stop
		f.stop = func() { first(); second() }
		f.wait(3 * time.Hour)
		if n := len(f.vault.logins); n < 10 || n > 35 {
			t.Errorf("%d attempts in three hours", n)
		}
		for i, c := range certs {
			f.want(c, domain.DeliveryPending, "vault login failed")
			if text := f.loginError(dests[i]); !strings.Contains(text, "invalid role") {
				t.Errorf("destination says %q", text)
			}
		}
		// Only one gets the right secret. Its login makes Vault forget the others' refusals.
		dests[0].Secrets[domain.SecretVaultSecretID] = "good"
		f.change(dests[0])
		f.wait(loginRetry + 40*time.Minute)
		f.want(certs[0], domain.DeliveryDelivered, "")
		if text := f.loginError(dests[0]); text != "" {
			t.Errorf("destination says %q", text)
		}
		f.want(certs[1], domain.DeliveryPending, "vault login failed")
		f.wait(time.Hour)
		for _, d := range dests[1:] {
			d.Secrets[domain.SecretVaultSecretID] = "good"
			f.change(d)
		}
		f.wait(loginRetry + 40*time.Minute)
		for _, c := range certs {
			f.want(c, domain.DeliveryDelivered, "")
		}
		if f.vault.locked {
			t.Errorf("Vault would have locked the role: %v", f.vault.logins)
		}
	})
}

// Vault still counts what it refused after a login that worked, also if the answer to that one came later.
func TestRefusedBeforeTheAnswerToAGoodLogin(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.refuse = func(l login) bool { return l.Secret != "good" }
		f.vault.answers = func(l login) time.Duration {
			if l.Secret == "good" {
				return 5 * time.Second
			}
			return 0
		}
		good := f.at(appRole("https://vault.test", "r", "good"))
		f.wait(time.Second)
		for i := range 8 {
			f.at(appRole("https://vault.test", "r", fmt.Sprint("bad", i)))
			f.wait(time.Second)
		}
		f.wait(5 * time.Minute)
		f.want(good, domain.DeliveryDelivered, "")
		if n := len(f.vault.logins); n < 2 || f.vault.locked {
			t.Errorf("%d refused, locked %v: %v", n, f.vault.locked, f.vault.logins)
		}
	})
}

// However often someone enters a wrong secret, the role is not locked.
func TestManyWrongSecrets(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.refuse = func(l login) bool { return l.Secret != "good" }
		d := appRole("https://vault.test", "r", "0")
		c := f.at(d)
		for i := range 8 {
			f.wait(time.Minute)
			d.Secrets[domain.SecretVaultSecretID] = fmt.Sprint(i + 1)
			f.change(d)
		}
		f.wait(time.Second)
		f.want(c, domain.DeliveryPending, "could lock it")
		if text := f.loginError(d); !strings.Contains(text, "could lock it") {
			t.Errorf("destination says %q", text)
		}
		d.Secrets[domain.SecretVaultSecretID] = "good"
		f.change(d)
		f.wait(loginRetry + time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		if f.vault.locked || len(f.vault.logins) != vaultlogin.MaxRefusals {
			t.Errorf("%d attempts, locked %v", len(f.vault.logins), f.vault.locked)
		}
	})
}

// One slow server must not take the workers that other destinations need.
func TestSlowServerLeavesRoomForOthers(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.slow = func(l login) time.Duration {
			if l.Address == "https://slow.test" {
				return 20 * time.Second
			}
			return 0
		}
		slow := appRole("https://slow.test", "r", "s")
		first := f.at(slow)
		for i := range 25 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		f.wait(time.Second)
		for range 5 { // at different moments of the pause
			start := time.Now()
			c := f.at(appRole("https://healthy.test", "r", "s"))
			for f.current(c).State != domain.DeliveryDelivered {
				if f.wait(time.Second); time.Since(start) > 15*time.Second {
					t.Fatalf("the healthy server got nothing for %s", time.Since(start))
				}
			}
			f.wait(17 * time.Second)
		}
		f.want(first, domain.DeliveryPending, "504")
		f.vault.set(func() { f.vault.slow = nil })
		f.change(slow)
		f.wait(time.Minute)
		if f.vault.writes != 31 {
			t.Errorf("%d of 31 delivered", f.vault.writes)
		}
	})
}

// A server that works, but slowly, is kept busy.
func TestSlowServerIsKeptBusy(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.takes = func(login) time.Duration { return 5 * time.Second }
		f.at(appRole("https://slow.test", "r", "s"))
		for i := range 19 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		f.wait(75 * time.Second) // 20 deliveries, two at a time, take 50 s at best
		if f.vault.writes != 20 {
			t.Errorf("%d of 20 delivered", f.vault.writes)
		}
	})
}

// One destination that fails must not hold back another on the same host, nor give it its error.
func TestBadMountLeavesOthersAlone(t *testing.T) {
	run(t, func(f *fixture) {
		for _, status := range []int{500, 429} {
			f.vault.set(func() {
				f.vault.fail = func(path string) error {
					if strings.HasPrefix(path, "bad") {
						return &vaultclient.Error{Status: status, Path: path}
					}
					return nil
				}
			})
			bad := appRole(fmt.Sprintf("https://%d.test", status), "r", "s")
			f.at(bad)
			good := appRole(fmt.Sprintf("https://%d.test", status), "r", "s")
			f.at(good)
			var certs []*domain.Certificate
			for i := range 12 {
				f.dest = bad
				f.version(f.certificate(fmt.Sprint("bad", status, "-", i)))
				f.dest = good
				c := f.certificate(fmt.Sprint("good", status, "-", i))
				f.version(c)
				certs = append(certs, c)
			}
			f.wait(5 * time.Second)
			left := 0
			for _, c := range certs {
				if d := f.current(c); d.State != domain.DeliveryDelivered || d.LastError != "" {
					left++
				}
			}
			if left > 0 {
				t.Errorf("%d: %d good deliveries are left", status, left)
			}
		}
	})
}

// While a server is sealed, few deliveries try it, and the others lose no attempts. So all follow soon
// after it is back.
func TestSealedServer(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.fail = func(string) error { return &vaultclient.Error{Status: 503} }
		tries := 0
		f.vault.takes = func(login) time.Duration { tries++; return 0 }
		for i := range 12 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		f.wait(75 * time.Minute)
		f.vault.set(func() {
			f.vault.fail = nil
			if tries > 60 {
				t.Errorf("%d attempts", tries)
			}
		})
		f.wait(maxPause + 90*time.Second)
		if f.vault.writes != 12 {
			t.Errorf("%d of 12 delivered", f.vault.writes)
		}
	})
}

// Others with wrong secrets must not use up the attempts that a corrected one needs.
func TestCorrectedSecretGoesFirst(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		f.vault.refuse = func(l login) bool { return !strings.HasPrefix(l.Secret, "good") }
		var dests []*domain.Destination
		var certs []*domain.Certificate
		for i := range 7 {
			dests = append(dests, appRole("https://vault.test", "r", fmt.Sprint("bad", i)))
			certs = append(certs, f.at(dests[i]))
		}
		f.wait(3 * time.Hour)
		for round := range 3 { // at different moments
			f.wait(time.Duration(round) * 7 * time.Minute)
			dests[0].Secrets[domain.SecretVaultSecretID] = fmt.Sprint("good", round)
			f.change(dests[0])
			f.wait(loginRetry + time.Minute)
			f.want(certs[0], domain.DeliveryDelivered, "")
			dests[0].Secrets[domain.SecretVaultSecretID] = "bad again"
			f.change(dests[0])
			f.version(certs[0])
			f.wait(time.Hour)
			f.want(certs[0], domain.DeliveryPending, "vault login failed")
		}
		if f.vault.locked {
			t.Error("Vault would have locked the role")
		}
	})
}

// Two destinations have the same secret, the role is repaired, and only one of them is changed.
func TestLoginErrorGoesAwayForAll(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.refuseAll(true)
		a, b := appRole("https://vault.test", "r", "s"), appRole("https://vault.test", "r", "s")
		f.at(a)
		c := f.at(b)
		f.wait(time.Second)
		if f.loginError(a) == "" || f.loginError(b) == "" {
			t.Error("no error")
		}
		f.vault.set(func() { f.vault.refuseAll(false) })
		f.change(a)
		f.wait(5 * time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		if text := f.loginError(a) + f.loginError(b); text != "" {
			t.Errorf("got %q", text)
		}
	})
}

// A server that never answers uses up the job's time, which must not hide the reason.
func TestReasonIsKeptAtTheTimeLimit(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.slow = func(login) time.Duration { return time.Hour }
		c := f.certificate("a.test")
		f.version(c)
		f.wait(jobTimeout + time.Second)
		f.want(c, domain.DeliveryPending, "vault request")
		list, err := f.st.ListJobs(f.ctx, c.ID)
		if err != nil || len(list) != 1 || !strings.Contains(list[0].LastError, "vault request") {
			t.Errorf("job %+v %v", list, err)
		}
		if rows, err := f.st.ListDeliveries(f.ctx, c.ID); err != nil || len(rows) != 1 || !strings.Contains(rows[0].LastError, "vault request") {
			t.Errorf("recorded %+v %v", rows, err)
		}
		if at := f.current(c).NextAttemptAt; at == nil || time.Until(*at) > 2*time.Minute {
			t.Errorf("next attempt %v", at)
		}
	})
}

// One destination shows that the login works again. Another with the same login goes on at once, although its
// own next attempt is far off.
func TestWorkingLoginHelpsOthers(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		f.vault.refuseAll(true)
		a, b := appRole("https://vault.test", "r", "s"), appRole("https://vault.test", "r", "s")
		f.at(a)
		c := f.at(b)
		f.wait(6 * time.Minute)
		if at := f.current(c).NextAttemptAt; at == nil || time.Until(*at) < 5*time.Minute {
			t.Fatalf("the test needs an attempt that is far off, not at %v", at)
		}
		f.vault.set(func() { f.vault.refuseAll(false) })
		f.change(a)
		f.wait(5 * time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

// A secret that starts to work, without a change here, is noticed although many others are wrong.
func TestRepairedRoleBesideWrongSecrets(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		good := ""
		f.vault.refuse = func(l login) bool { return l.Secret != good }
		var certs []*domain.Certificate
		for i := range 7 {
			certs = append(certs, f.at(appRole("https://vault.test", "r", fmt.Sprint(i))))
		}
		f.wait(2 * time.Hour)
		for i, c := range certs {
			f.vault.set(func() { good = fmt.Sprint(i) })
			start := time.Now()
			for f.current(c).State != domain.DeliveryDelivered {
				if f.wait(5 * time.Minute); time.Since(start) > 2*time.Hour {
					t.Fatalf("secret %d was not tried for two hours", i)
				}
			}
		}
		if f.vault.locked {
			t.Error("Vault would have locked the role")
		}
	})
}

// A mount that does not answer, or answers 503, holds up only itself while the server says that it is well.
func TestDeadMountOfHealthyServer(t *testing.T) {
	for name, fail := range map[string]func(*fakeVault){
		"503": func(v *fakeVault) {
			v.fail = func(path string) error {
				if strings.HasPrefix(path, "bad") {
					return &vaultclient.Error{Status: 503}
				}
				return nil
			}
		},
		"no answer": func(v *fakeVault) { v.hangs = "dead" },
	} {
		t.Run(name, func(t *testing.T) {
			run(t, func(f *fixture) {
				f.vault.healthy = true
				fail(f.vault)
				bad, good := appRole("https://vault.test", "r", "s"), appRole("https://vault.test", "r", "s")
				bad.Config = []byte(strings.Replace(string(bad.Config), `"kv"`, `"dead"`, 1))
				f.at(bad)
				f.at(good)
				for i := range 12 {
					f.dest = bad
					f.version(f.certificate(fmt.Sprint("bad", i)))
					f.dest = good
					f.version(f.certificate(fmt.Sprint("good", i)))
				}
				f.wait(40 * time.Second)
				done := 0
				for path := range f.vault.entries {
					if strings.HasPrefix(path, "good") {
						done++
					}
				}
				if done != 12 {
					t.Errorf("%d of 12 delivered", done)
				}
			})
		})
	}
}

// After a pause one request finds out whether the server works.
func TestOneProbeAfterAPause(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.slow = func(login) time.Duration { return 10 * time.Second }
		for i := range 20 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		f.wait(11 * time.Second)
		f.vault.set(func() { f.vault.calls = nil })
		f.wait(minPause + 5*time.Second)
		if n := len(f.vault.calls); n != 1 {
			t.Errorf("%d requests after the pause", n)
		}
	})
}

// Vault counts a refused login although its answer comes too late.
func TestRefusedLoginsWithoutAnswer(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(2 * time.Minute)
		f.vault.healthy, f.vault.lost = true, true
		f.vault.refuse = func(l login) bool { return l.Secret != "good" }
		d := appRole("https://vault.test", "r", "wrong")
		c := f.at(d)
		f.at(appRole("https://vault.test", "r", "wrong too"))
		first := f.stop
		f.start() // another replica
		second := f.stop
		f.stop = func() { first(); second() }
		f.wait(time.Hour)
		if f.vault.locked {
			t.Fatal("Vault would have locked the role")
		}
		if n := len(f.vault.logins); n < 8 {
			t.Errorf("only %d logins in an hour", n)
		}
		f.vault.set(func() { f.vault.lost = false })
		d.Secrets[domain.SecretVaultSecretID] = "good"
		f.change(d)
		f.wait(loginRetry + 2*time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		if f.vault.locked {
			t.Error("Vault would have locked the role")
		}
	})
}

// Logins that were carried out in vain do not hold up the right secret for long, and count no more once it works.
func TestSlowLoginsWithTheRightSecret(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.lost = true
		f.vault.refuseAll(false)
		c := f.at(appRole("https://vault.test", "r", "s"))
		f.wait(80 * time.Second) // two attempts
		f.vault.set(func() { f.vault.lost = false })
		f.wait(2 * time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		attempts, err := f.st.ListLoginAttempts(f.ctx)
		f.must(err)
		for _, a := range attempts {
			if !a.Forgiven {
				t.Errorf("still counts: %+v", a)
			}
		}
	})
}

// Many mounts that answer 503 do not keep a good one on the same server waiting, although it came last.
func TestGoodMountAmongManyBad(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly(30 * time.Minute)
		f.vault.fail = func(path string) error {
			if path != "good" {
				return &vaultclient.Error{Status: 503}
			}
			return nil
		}
		f.dest = appRole("https://vault.test", "r", "s")
		f.dest.ID = uuid.Nil
		f.must(f.st.CreateDestination(f.ctx, f.dest))
		c := f.certificate("good")
		f.version(c)
		synctest.Wait()
		f.stop()
		for range 100 {
			f.at(appRole("https://vault.test", "r", "s"))
		}
		v := f.version(c) // comes last
		f.start()
		f.wait(10 * time.Second)
		f.want(c, domain.DeliveryDelivered, "")
		f.wantEntry("good", v)
	})
}

// A delivery that was claimed and then had to wait is not put behind those that came later.
func TestWaitingKeepsThePlace(t *testing.T) {
	run(t, func(f *fixture) {
		f.stop()
		f.vault.takes = func(login) time.Duration { return 20 * time.Second }
		var certs []*domain.Certificate
		for range 6 {
			certs = append(certs, f.at(appRole("https://vault.test", "r", "s")))
		}
		f.wait(time.Minute)
		began := time.Now()
		f.start()
		f.wait(10 * time.Second)
		for _, c := range certs {
			list, err := f.st.ListJobs(f.ctx, c.ID)
			f.must(err)
			if len(list) != 1 || !list[0].RunAt.Before(began) {
				t.Errorf("jobs %+v", list)
			}
		}
	})
}
