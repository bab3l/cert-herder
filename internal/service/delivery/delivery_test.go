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
	"github.com/cert-herder/cert-herder/internal/vaultclient"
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
	c := &fakeClient{fakeVault: f, login: l, gate: gate}
	return func(string) (port.Destination, error) { return c, nil }, nil
}

// logIn is called and returns with the lock held.
func (c *fakeClient) logIn() error {
	c.mu.Unlock()
	done, err := c.gate(context.Background())
	c.mu.Lock()
	if err != nil {
		return err
	}
	if c.roles == nil {
		c.roles = map[string]*role{}
	}
	r := c.roles[c.login.roleID]
	if r == nil {
		r = &role{}
		c.roles[c.login.roleID] = r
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
	c.mu.Unlock()
	done(err)
	c.mu.Lock()
	return err
}

func (c *fakeClient) ask(ctx context.Context, path string) error {
	if c.refuse != nil && !c.loggedIn {
		if err := c.logIn(); err != nil {
			return err
		}
	}
	c.calls = append(c.calls, time.Now())
	if c.slow != nil {
		if d := c.slow(c.login); d > 0 {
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
	if c.fail == nil {
		return nil
	}
	return c.fail(path)
}

// refuseAll makes every login fail from now on, and ends those there are.
func (f *fakeVault) refuseAll(all bool) {
	f.refuse = func(login) bool { return all }
}

func (c *fakeClient) Deliver(ctx context.Context, req port.DeliveryRequest) (port.DeliveryState, error) {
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

func (c *fakeClient) Inspect(ctx context.Context, path string) (port.DeliveryState, error) {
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

// migrating is held during migrations, because goose has global settings.
var migrating sync.Mutex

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
		migrating.Lock()
		err = sqlstore.Migrate(t.Context(), db, "sqlite")
		migrating.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		f := &fixture{t: t, ctx: t.Context(), store: sqlstore.New(db, "sqlite"), vault: &fakeVault{entries: map[string]entry{}}}
		f.st = f.store.Tenant(domain.DefaultTenant)
		f.dest = &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
		f.must(f.st.CreateDestination(f.ctx, f.dest))
		f.start()
		defer func() { f.stop() }()
		test(f)
	})
}

func (f *fixture) slowly() {
	f.stop()
	f.interval = 30 * time.Minute
	f.start()
}

// lazyRunner asks the database less often when nothing happens, because the tests pass through days.
type lazyRunner struct {
	port.JobRunner
	mu    sync.Mutex
	until time.Time
	pause time.Duration
}

func (r *lazyRunner) wake() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.until = time.Time{}
}

func (r *lazyRunner) ClaimJob(ctx context.Context, c port.JobClaim) (*domain.Job, error) {
	if !c.Delivery {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.Now.Before(r.until) {
		return nil, nil
	}
	// A tenant whose slots are taken may have more to do, so that is no reason to pause.
	full := false
	skip := c.Skip
	c.Skip = func(id domain.TenantID) bool {
		s := skip(id)
		full = full || s
		return s
	}
	j, err := r.JobRunner.ClaimJob(ctx, c)
	if j == nil && err == nil && !full {
		r.until = c.Now.Add(r.pause)
	}
	return j, err
}

// start begins a new process.
func (f *fixture) start() {
	r := &lazyRunner{JobRunner: f.store, pause: time.Minute}
	f.svc = New(f.store, &audit.Logger{Repo: f.store}, clock.Real{}, true)
	svc := f.svc
	svc.clients.open = func(tenant domain.TenantID, l login) (connection, error) { return f.vault.open(l, svc.gate(tenant, l)) }
	if f.interval != 0 {
		f.svc.interval, r.pause = f.interval, 5*time.Minute
	}
	w := jobs.NewWorker(r, f.svc.JobHandlers())
	f.svc.Wake = func() { r.wake(); w.Wake() }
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
		f.slowly()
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
		f.wait(reconcileInterval)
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
		f.wait(2 * reconcileInterval)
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
		f.slowly()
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
		f.vault.refuseAll(true)
		var certs []*domain.Certificate
		for i := range 12 {
			c := f.certificate(fmt.Sprint(i, ".test"))
			certs = append(certs, c)
			f.version(c)
		}
		// Restarts at awkward moments do not lead to more attempts.
		for _, d := range []time.Duration{time.Second, time.Minute, 5 * time.Minute, time.Hour, 6 * time.Hour} {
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
		if len(logins) < 20 {
			t.Errorf("only %d attempts in seven hours", len(logins))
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
		synctest.Wait()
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

func TestOutage(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly()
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
		for i := range 50 {
			f.version(f.certificate(fmt.Sprint(i, ".test")))
		}
		synctest.Wait()
		if n := len(f.vault.calls); n > 8 {
			t.Errorf("%d connections", n)
		}
		f.vault.set(func() { f.vault.fail = nil })
		f.wait(3 * time.Minute)
		if f.vault.writes != 50 {
			t.Errorf("%d of 50 delivered", f.vault.writes)
		}
	})
}

func TestDrift(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly()
		c := f.certificate("a.test")
		v := f.version(c)
		synctest.Wait()
		f.vault.set(func() { delete(f.vault.entries, "a.test") })
		f.wait(checkInterval + 40*time.Minute)
		f.wantEntry("a.test", v)
		f.want(c, domain.DeliveryDelivered, "written again")
		f.wait(2 * repairInterval)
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
		f.wait(2 * repairInterval)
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
		for range 4 * 24 {
			f.wait(time.Hour)
			if f.current(c).State == domain.DeliveryDrifted {
				drifted++
			}
		}
		close(stop)
		if n := f.vault.writes - writes; n < 2 || n > 5 {
			t.Errorf("%d repairs in four days", n)
		}
		if drifted < 48 {
			t.Errorf("shown as drifted for only %d of 96 hours", drifted)
		}
		f.version(c)
		synctest.Wait()
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestCheckIsRejected(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly()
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
		f.wait(reconcileInterval)
		f.wantEntry("a.test", v)
		if got := f.current(c); got.State != domain.DeliveryDelivered || got.HasPrivateKey {
			t.Errorf("got %+v", got)
		}
	})
}

func TestNothingToDeliver(t *testing.T) {
	run(t, func(f *fixture) {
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

func (f *fixture) change(d *domain.Destination) {
	f.t.Helper()
	f.must(f.st.UpdateDestination(f.ctx, d))
	f.svc.DestinationChanged()
}

// A correction must not wait for the next attempt of what failed before.
func TestCorrectedDestinationIsTriedAtOnce(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.fail = func(string) error { return &vaultclient.Error{Status: 503} }
		c := f.certificate("a.test")
		f.version(c)
		f.wait(3 * time.Hour)
		f.want(c, domain.DeliveryPending, "503")
		f.vault.set(func() { f.vault.fail = nil })
		f.change(f.dest)
		f.wait(time.Second)
		f.want(c, domain.DeliveryDelivered, "")
	})
}

func TestDestinationsShareARole(t *testing.T) {
	run(t, func(f *fixture) {
		f.slowly()
		const url = "https://vault.test"
		f.vault.refuse = func(l login) bool { return l.secret != "good" }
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
		f.wait(6 * time.Hour)
		if n := len(f.vault.logins); n < 20 || n > 60 {
			t.Errorf("%d attempts in six hours", n)
		}
		for i, c := range certs {
			f.want(c, domain.DeliveryPending, "vault login failed")
			if text, err := LoginError(f.ctx, f.st, dests[i]); err != nil || !strings.Contains(text, "invalid role") {
				t.Errorf("destination says %q %v", text, err)
			}
		}
		// Only one gets the right secret. Its login makes Vault forget the others' refusals.
		dests[0].Secrets[domain.SecretVaultSecretID] = "good"
		f.change(dests[0])
		f.wait(loginRetry + 40*time.Minute)
		f.want(certs[0], domain.DeliveryDelivered, "")
		if text, err := LoginError(f.ctx, f.st, dests[0]); err != nil || text != "" {
			t.Errorf("destination says %q %v", text, err)
		}
		f.want(certs[1], domain.DeliveryPending, "vault login failed")
		f.wait(3 * time.Hour)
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

// However often someone enters a wrong secret, the role is not locked.
func TestManyWrongSecrets(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.refuse = func(l login) bool { return l.secret != "good" }
		d := appRole("https://vault.test", "r", "0")
		c := f.at(d)
		for i := range 8 {
			f.wait(time.Minute)
			d.Secrets[domain.SecretVaultSecretID] = fmt.Sprint(i + 1)
			f.change(d)
		}
		f.wait(time.Second)
		f.want(c, domain.DeliveryPending, "would lock it")
		d.Secrets[domain.SecretVaultSecretID] = "good"
		f.change(d)
		f.wait(loginRetry + time.Minute)
		f.want(c, domain.DeliveryDelivered, "")
		if f.vault.locked || len(f.vault.logins) != maxRefusals {
			t.Errorf("%d attempts, locked %v", len(f.vault.logins), f.vault.locked)
		}
	})
}

// One slow server must not take the workers that other destinations need.
func TestSlowServerLeavesRoomForOthers(t *testing.T) {
	run(t, func(f *fixture) {
		f.vault.slow = func(l login) time.Duration {
			if l.address == "https://slow.test" {
				return 20 * time.Second
			}
			return 0
		}
		slow := appRole("https://slow.test", "r", "s")
		first := f.at(slow)
		for i := range 200 {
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
		if f.vault.writes != 206 {
			t.Errorf("%d of 206 delivered", f.vault.writes)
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
