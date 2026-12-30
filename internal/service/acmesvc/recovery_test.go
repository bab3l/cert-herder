package acmesvc

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/crypto"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/port"
)

// All tests here run on the clock of a synctest bubble.

// sleep also waits for what happens at its end, so that its results can be read.
func sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// replica is a server that shares the database with others.
type replica struct {
	testStore
	svc  *Service
	skew time.Duration
	poll time.Duration // how often it looks for jobs
	// cut keeps it from the database: it has died, is paused, or the network is down.
	cut atomic.Bool
	// lostAnswers is the number of times that extending the lock works, but looks as if it had not.
	lostAnswers atomic.Int32
	// jump is by how much the wall clock was set while it runs.
	jump  atomic.Int64
	order func(ctx context.Context) (*port.IssuedCertificate, error)
}

func (r *replica) Now() time.Time { return time.Now().Add(r.skew + time.Duration(r.jump.Load())) }

var errCut = errors.New("no database")

func (r *replica) Tenant(id domain.TenantID) port.TenantStore {
	return replicaTenant{r.Store.Tenant(id), r}
}

func (r *replica) ClaimJob(ctx context.Context, c port.JobClaim) (*domain.Job, error) {
	if r.cut.Load() {
		return nil, nil
	}
	c.Now, c.Until = c.Now.Add(r.skew), c.Until.Add(r.skew) // the worker has no clock of its own to set
	return r.Store.ClaimJob(ctx, c)
}

func (r *replica) ExtendJob(ctx context.Context, j *domain.Job, until time.Time) (bool, error) {
	if r.cut.Load() {
		return false, errCut
	}
	return r.Store.ExtendJob(ctx, j, until.Add(r.skew))
}

func (r *replica) ReleaseJob(ctx context.Context, j *domain.Job) (bool, error) {
	if r.cut.Load() {
		return false, errCut
	}
	return r.Store.ReleaseJob(ctx, j)
}

type replicaTenant struct {
	port.TenantStore
	r *replica
}

func (t replicaTenant) ExtendRenewal(ctx context.Context, id uuid.UUID, lock time.Time, to time.Time) (bool, error) {
	if t.r.cut.Load() {
		return false, errCut
	}
	ok, err := t.TenantStore.ExtendRenewal(ctx, id, lock, to)
	if err == nil && t.r.lostAnswers.Add(-1) >= 0 {
		return false, errors.New("connection reset")
	}
	return ok, err
}

func (t replicaTenant) FinishRenewal(ctx context.Context, id uuid.UUID, lock time.Time, status domain.CertificateStatus, failures int, next *time.Time) error {
	if t.r.cut.Load() {
		return errCut
	}
	return t.TenantStore.FinishRenewal(ctx, id, lock, status, failures, next)
}

func (t replicaTenant) InsertCertificateVersion(ctx context.Context, v *domain.CertificateVersion) error {
	if t.r.cut.Load() {
		return errCut
	}
	return t.TenantStore.InsertCertificateVersion(ctx, v)
}

func (r *replica) Issue(ctx context.Context, _ *domain.Certificate) (*port.IssuedCertificate, error) {
	return r.order(ctx)
}

func (r *replica) RenewReplacing(ctx context.Context, _ *domain.Certificate, _ []byte) (*port.IssuedCertificate, error) {
	return r.order(ctx)
}

type cluster struct {
	*testing.T
	st     testStore
	id     uuid.UUID
	issued *port.IssuedCertificate
	end    chan struct{} // closed when the test ends
}

func newCluster(t *testing.T) *cluster {
	c := &cluster{T: t, end: make(chan struct{})}
	c.st, c.id, c.issued = lockingFixture(t, time.Now())
	return c
}

// replica returns one whose clock is wrong by skew. Its orders succeed at once unless changed before start.
func (c *cluster) replica(skew time.Duration) *replica {
	r := &replica{testStore: c.st, skew: skew, poll: time.Minute}
	r.order = func(context.Context) (*port.IssuedCertificate, error) { return c.issued, nil }
	r.svc = &Service{Store: r, Issuer: perTenant(r), Clock: r}
	return r
}

func (c *cluster) start(r *replica) {
	ctx, cancel := context.WithCancel(c.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w := jobs.NewWorker(r, r.svc.JobHandlers(30*24*time.Hour))
		w.Poll = r.poll
		w.Run(ctx)
	}()
	c.Cleanup(func() { cancel(); <-done })
}

// die makes the order hang while the replica is cut off for good.
func (c *cluster) die(r *replica) func(context.Context) (*port.IssuedCertificate, error) {
	return func(context.Context) (*port.IssuedCertificate, error) {
		r.cut.Store(true)
		<-c.end
		return nil, errors.New("dead")
	}
}

func (c *cluster) must(err error) {
	c.Helper()
	if err != nil {
		c.Fatal(err)
	}
}

// check compares the state after everything has ended.
func (c *cluster) check(versions int, state domain.JobState) {
	c.Helper()
	cert, err := c.st.GetCertificate(c.Context(), c.id)
	c.must(err)
	list, err := c.st.ListVersions(c.Context(), c.id)
	c.must(err)
	if len(list) != versions || cert.Status != domain.StatusIssued || cert.RenewalStartedAt != nil || cert.RenewalFailures != 0 || cert.RenewalNextAttemptAt != nil {
		c.Errorf("%d versions, want %d; %+v", len(list), versions, cert)
	}
	all, err := c.st.ListJobs(c.Context(), c.id)
	c.must(err)
	if len(all) != 1 || all[0].State != state {
		c.Errorf("jobs %+v", all)
	}
}

func TestRecovery_interruptedOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		kind  domain.JobKind
		skew  time.Duration // of the replica that takes over
		limit time.Duration
	}{
		"issue":           {domain.JobCertIssue, 0, 3 * time.Minute},
		"renew":           {domain.JobCertRenew, 0, 3 * time.Minute},
		"scheduled":       {domain.JobCertRenewDue, 0, 3 * time.Minute},
		"clock is ahead":  {domain.JobCertIssue, time.Minute, 3 * time.Minute},
		"clock is behind": {domain.JobCertIssue, -time.Minute, 4 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				defer close(c.end)
				versions := 1
				if tc.kind == domain.JobCertRenewDue {
					now := time.Now()
					c.must(c.st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
						CertificateID: c.id, NotBefore: now.Add(-89 * 24 * time.Hour), NotAfter: now.Add(24 * time.Hour), CreatedAt: now.Add(-89 * 24 * time.Hour),
					}))
					versions++
				}
				a := c.replica(0)
				var died, repeated time.Time
				hang := c.die(a)
				a.order = func(ctx context.Context) (*port.IssuedCertificate, error) {
					time.Sleep(4 * time.Minute) // alive so far
					died = time.Now()
					return hang(ctx)
				}
				c.start(a)
				_, err := c.st.EnqueueJobIfNone(t.Context(), &domain.Job{Kind: tc.kind, SubjectID: c.id, MaxAttempts: 2, RunAt: time.Now()})
				c.must(err)
				sleep(time.Minute)
				b := c.replica(tc.skew)
				b.poll = 5 * time.Second // as in production
				b.order = func(context.Context) (*port.IssuedCertificate, error) {
					repeated = time.Now()
					return c.issued, nil
				}
				c.start(b)
				sleep(10 * time.Minute)
				if took := repeated.Sub(died); died.IsZero() || repeated.IsZero() || took <= 0 || took >= tc.limit {
					t.Errorf("died %s, repeated %s, after %s", died, repeated, took)
				}
				c.check(versions, domain.JobSucceeded)
			})
		})
	}
}

func TestRecovery_slowOrderKeepsTheLock(t *testing.T) {
	for _, skew := range []time.Duration{-time.Minute, 0, time.Minute} {
		t.Run(skew.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				defer close(c.end)
				a, b := c.replica(0), c.replica(skew)
				var orders atomic.Int32
				slow := func(ctx context.Context) (*port.IssuedCertificate, error) {
					orders.Add(1)
					a.lostAnswers.Store(2)
					b.lostAnswers.Store(2)
					select {
					case <-time.After(25 * time.Minute):
						return c.issued, nil
					case <-ctx.Done():
						return nil, context.Cause(ctx)
					}
				}
				a.order, b.order = slow, slow
				c.start(a)
				c.start(b)
				_, err := a.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
				c.must(err)
				sleep(time.Minute)
				for range 23 {
					sleep(time.Minute)
					now := b.svc.now()
					_, err := c.st.RepairAbandonedRenewals(t.Context(), now.Add(-b.svc.staleAfter()))
					c.must(err)
					if err := b.svc.RenewACME(t.Context(), domain.DefaultTenant, c.id); !errors.Is(err, ErrInProgress) {
						t.Fatalf("got %v", err)
					}
					// So does a replica with version 0.4.0.
					if ok, err := c.st.ClaimRenewal(t.Context(), c.id, now, now.Add(-30*time.Minute)); ok || err != nil {
						t.Fatal(ok, err)
					}
				}
				sleep(5 * time.Minute)
				if orders.Load() != 1 {
					t.Errorf("%d orders", orders.Load())
				}
				c.check(1, domain.JobSucceeded)
			})
		})
	}
}

// The first replica is cut off, but goes on. It must give up before another starts, and not store what it gets.
func TestRecovery_lostLock(t *testing.T) {
	for _, skew := range []time.Duration{0, time.Minute} {
		t.Run(skew.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				defer close(c.end)
				a := c.replica(0)
				told := 0
				a.svc.Stored = func(context.Context, domain.TenantID, uuid.UUID) error { told++; return nil }
				var stopped, repeated time.Time
				a.poll = time.Second
				a.order = func(ctx context.Context) (*port.IssuedCertificate, error) {
					a.cut.Store(true)
					<-ctx.Done()
					stopped = time.Now()
					if !errors.Is(context.Cause(ctx), port.ErrLockLost) {
						t.Errorf("stopped by %v", context.Cause(ctx))
					}
					time.Sleep(4 * time.Minute)
					a.cut.Store(false)
					return c.issued, nil // as if the CA had been faster
				}
				c.start(a)
				_, err := a.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
				c.must(err)
				sleep(5 * time.Second)
				b := c.replica(skew)
				b.poll = 5 * time.Second // to be there soon after the lock ends
				b.order = func(context.Context) (*port.IssuedCertificate, error) {
					repeated = time.Now()
					return c.issued, nil
				}
				c.start(b)
				sleep(6 * time.Minute)
				if stopped.IsZero() || !stopped.Before(repeated) {
					t.Errorf("stopped %s, repeated %s", stopped, repeated)
				}
				if told != 0 {
					t.Error("delivered a certificate that was not stored")
				}
				c.check(1, domain.JobSucceeded)
			})
		})
	}
}

// The database was away for so long that the replica gave up, but nobody took over. It starts again itself.
func TestRecovery_outage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		defer close(c.end)
		a := c.replica(0)
		orders := 0
		a.order = func(ctx context.Context) (*port.IssuedCertificate, error) {
			if orders++; orders > 1 {
				return c.issued, nil
			}
			a.cut.Store(true)
			<-ctx.Done()
			a.cut.Store(false)
			return nil, ctx.Err()
		}
		c.start(a)
		_, err := a.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
		c.must(err)
		sleep(4 * time.Minute)
		if orders != 2 {
			t.Errorf("%d orders", orders)
		}
		c.check(1, domain.JobSucceeded)
	})
}

// Every order kills the process, which is started again at once.
func TestRecovery_crashLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		defer close(c.end)
		_, err := (&Service{Store: c.st}).Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
		c.must(err)
		var orders []time.Time
		for end := time.Now().Add(2 * time.Hour); time.Now().Before(end); time.Sleep(time.Second) {
			r := c.replica(0)
			var died atomic.Bool
			hang := c.die(r)
			r.order = func(ctx context.Context) (*port.IssuedCertificate, error) {
				orders = append(orders, time.Now())
				died.Store(true)
				return hang(ctx)
			}
			c.start(r)
			for !died.Load() && time.Now().Before(end) {
				sleep(time.Second)
			}
			r.cut.Store(true)
		}
		var waits []time.Duration
		for i := 1; i < len(orders); i++ {
			waits = append(waits, orders[i].Sub(orders[i-1]).Round(5*time.Minute))
		}
		if want := []time.Duration{0, 15 * time.Minute, 30 * time.Minute, time.Hour}; !slices.Equal(waits, want) {
			t.Errorf("waited %v, want %v", waits, want)
		}
		// Whoever asks again does not have to wait.
		before := len(orders)
		r := c.replica(0)
		r.order = func(context.Context) (*port.IssuedCertificate, error) {
			orders = append(orders, time.Now())
			return c.issued, nil
		}
		c.start(r)
		_, err = r.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
		c.must(err)
		sleep(time.Minute)
		if len(orders) != before+1 {
			t.Errorf("%d orders after the request", len(orders)-before)
		}
		c.check(1, domain.JobSucceeded)
	})
}

// A replica with version 0.4.0 stores when it started, and does not renew the lock.
func TestRecovery_lockOfOldVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		defer close(c.end)
		began := time.Now()
		ok, err := c.st.ClaimRenewal(t.Context(), c.id, began, began.Add(-30*time.Minute))
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		a := c.replica(0)
		var ordered time.Time
		a.order = func(context.Context) (*port.IssuedCertificate, error) {
			ordered = time.Now()
			return c.issued, nil
		}
		c.start(a)
		_, err = a.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
		c.must(err)
		sleep(40 * time.Minute)
		if took := ordered.Sub(began); took < 30*time.Minute || took > 31*time.Minute {
			t.Errorf("ordered after %s", took)
		}
		c.check(1, domain.JobSucceeded)
	})
}

// issue orders in the background with the replica's own service.
func (c *cluster) issue(r *replica) *error {
	result := new(error)
	*result = errors.New("still running")
	go func() { *result = r.svc.IssueACME(c.Context(), domain.DefaultTenant, c.id) }()
	return result
}

// takes returns an order that lasts d, and stores when it stopped if it was stopped before.
func (c *cluster) takes(d time.Duration, stopped *time.Time) func(context.Context) (*port.IssuedCertificate, error) {
	return func(ctx context.Context) (*port.IssuedCertificate, error) {
		select {
		case <-time.After(d):
			return c.issued, nil
		case <-ctx.Done():
			*stopped = time.Now()
			return nil, context.Cause(ctx)
		}
	}
}

// While a machine is suspended, its timers and its monotonic clock stand still.
func TestRecovery_suspended(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		a, b := c.replica(0), c.replica(0)
		var stopped, none time.Time
		a.order, b.order = c.takes(10*time.Minute, &stopped), c.takes(5*time.Minute, &none)
		first := c.issue(a)
		sleep(20*time.Second + time.Millisecond)
		a.jump.Store(int64(130 * time.Second))
		b.jump.Store(int64(130 * time.Second))
		resumed := time.Now()
		second := c.issue(b)
		sleep(10 * time.Minute)
		if !errors.Is(*first, port.ErrLockLost) || *second != nil {
			t.Errorf("first %v, second %v", *first, *second)
		}
		if took := stopped.Sub(resumed); stopped.IsZero() || took > lockCheck {
			t.Errorf("stopped after %s", took)
		}
	})
}

// Others go by the right time, so the lock must last as long as before.
func TestRecovery_clockSetBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		a, b := c.replica(0), c.replica(0)
		var stopped time.Time
		a.order = c.takes(20*time.Minute, &stopped)
		first := c.issue(a)
		sleep(20 * time.Second)
		a.jump.Store(int64(-10 * time.Minute))
		for range 19 {
			sleep(time.Minute)
			if err := b.svc.RenewACME(t.Context(), domain.DefaultTenant, c.id); !errors.Is(err, ErrInProgress) {
				t.Fatalf("got %v", err)
			}
		}
		sleep(2 * time.Minute)
		if *first != nil {
			t.Error(*first)
		}
	})
}

// The database answers, and says that the lock is gone.
func TestRecovery_lockTaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCluster(t)
		a := c.replica(0)
		var stopped time.Time
		a.order = c.takes(10*time.Minute, &stopped)
		result := c.issue(a)
		sleep(time.Second)
		began := time.Now()
		_, err := c.st.RepairAbandonedRenewals(t.Context(), began.Add(time.Hour))
		c.must(err)
		sleep(time.Minute)
		if took := stopped.Sub(began); stopped.IsZero() || took > lockRenewal || !errors.Is(*result, port.ErrLockLost) {
			t.Errorf("stopped after %s: %v", took, *result)
		}
	})
}

// failingRelease is a database that is lost when a lock is released.
type failingRelease struct{ *replica }

func (f failingRelease) Tenant(id domain.TenantID) port.TenantStore {
	return failingReleaseTenant{f.replica.Tenant(id)}
}

type failingReleaseTenant struct{ port.TenantStore }

func (failingReleaseTenant) FinishRenewal(context.Context, uuid.UUID, time.Time, domain.CertificateStatus, int, *time.Time) error {
	return errCut
}

// The new version is stored, but the lock cannot be released, or the process dies before that.
func TestRecovery_storedButNotReleased(t *testing.T) {
	for _, kind := range []domain.JobKind{domain.JobCertIssue, domain.JobCertRenew, domain.JobCertRenewDue} {
		for _, dies := range []bool{false, true} {
			t.Run(string(kind)+map[bool]string{true: " dies"}[dies], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := newCluster(t)
					defer close(c.end)
					now := time.Now()
					old := domain.CertificateVersion{CertificateID: c.id, NotBefore: now.Add(-89 * 24 * time.Hour), NotAfter: now.Add(24 * time.Hour), CreatedAt: now.Add(-89 * 24 * time.Hour)}
					c.must(c.st.InsertCertificateVersion(t.Context(), &old))
					_, err := c.st.EnqueueJobIfNone(t.Context(), &domain.Job{Kind: kind, SubjectID: c.id, MaxAttempts: 2, RunAt: now, Baseline: old.ID.String()})
					c.must(err)
					a := c.replica(0)
					if dies {
						a.svc.Stored = func(context.Context, domain.TenantID, uuid.UUID) error {
							a.cut.Store(true)
							<-c.end
							return nil
						}
					} else {
						a.svc.Store = failingRelease{a}
					}
					c.start(a)
					sleep(time.Second)
					c.start(c.replica(0))
					sleep(10 * time.Minute)
					_, err = c.st.RepairAbandonedRenewals(t.Context(), time.Now().Add(-defaultStaleAfter))
					c.must(err)
					c.check(2, domain.JobSucceeded)
				})
			})
		}
	}
}

// The CA failed often and there is no certificate, so the wait has grown to a day. Then somebody requests one.
func TestRecovery_afterManyFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		interrupt bool // the process was told to stop
		limit     time.Duration
	}{"dies": {false, time.Hour + 3*time.Minute}, "stopped": {true, 4 * time.Minute}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				defer close(c.end)
				a := c.replica(0)
				a.order = func(context.Context) (*port.IssuedCertificate, error) { return nil, errors.New("CA down") }
				for range 8 {
					_ = a.svc.IssueACME(t.Context(), domain.DefaultTenant, c.id)
				}
				var died, repeated time.Time
				hang := c.die(a)
				a.order = func(ctx context.Context) (*port.IssuedCertificate, error) {
					if tc.interrupt {
						a.svc.Interrupt()
						cert, err := c.st.GetCertificate(ctx, c.id)
						if err != nil || cert.RenewalFailures != 8 {
							t.Errorf("%d failures, %v", cert.RenewalFailures, err)
						}
					}
					died = time.Now()
					return hang(ctx)
				}
				_, err := a.svc.Enqueue(t.Context(), domain.DefaultTenant, c.id, domain.JobCertIssue)
				c.must(err)
				c.start(a)
				sleep(time.Minute)
				b := c.replica(0)
				b.order = func(context.Context) (*port.IssuedCertificate, error) {
					repeated = time.Now()
					return c.issued, nil
				}
				c.start(b)
				sleep(2 * time.Hour)
				if took := repeated.Sub(died); died.IsZero() || repeated.IsZero() || took > tc.limit {
					t.Errorf("repeated after %s", took)
				}
				c.check(1, domain.JobSucceeded)
			})
		})
	}
}

// slowSigner is an internal CA that takes its time.
type slowSigner struct {
	signerFor
	wait func(context.Context)
}

func (s slowSigner) Sign(ctx context.Context, r port.SignRequest) (*port.SignedCertificate, error) {
	s.wait(ctx)
	return s.signerFor.Sign(context.WithoutCancel(ctx), r) // as if the CA had been faster than the loss
}

func TestRecovery_signing(t *testing.T) {
	for name, cut := range map[string]bool{"slow": false, "loses the lock": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCluster(t)
				issuer := &domain.Issuer{Name: "ca", Type: domain.IssuerBuiltin, Config: []byte(`{}`)}
				c.must(c.st.CreateIssuer(t.Context(), issuer))
				cert, err := c.st.GetCertificate(t.Context(), c.id)
				c.must(err)
				cert.ProviderKind, cert.ACMEProvider, cert.IssuerID = domain.ProviderKindInternal, "", &issuer.ID
				c.must(c.st.UpdateCertificate(t.Context(), cert))
				csr, _, err := crypto.GenerateCSR(cert, "ec256")
				c.must(err)

				a, b := c.replica(0), c.replica(time.Minute)
				began := time.Now()
				var lasted time.Duration
				a.svc.Signer = func(context.Context, port.TenantStore, *domain.Issuer) (port.Signer, error) {
					return slowSigner{signerFor{t: t}, func(ctx context.Context) {
						a.cut.Store(cut)
						select {
						case <-time.After(10 * time.Minute):
						case <-ctx.Done():
						}
						lasted = time.Since(began)
						if cut {
							time.Sleep(5 * time.Minute)
							a.cut.Store(false)
						}
					}}, nil
				}
				signed := errors.New("still running")
				go func() { _, signed = a.svc.SignCSR(t.Context(), domain.DefaultTenant, c.id, uuid.Nil, csr, true) }()
				for range 9 {
					sleep(time.Minute)
					err := b.svc.IssueACME(t.Context(), domain.DefaultTenant, c.id)
					if cut && err == nil {
						break
					}
					if cut == errors.Is(err, ErrInProgress) && time.Since(began) > 3*time.Minute || !cut && !errors.Is(err, ErrInProgress) {
						t.Fatalf("after %s the other replica got %v", time.Since(began), err)
					}
				}
				sleep(10 * time.Minute)
				versions, err := c.st.ListVersions(t.Context(), c.id)
				c.must(err)
				if errors.Is(signed, ErrInProgress) != cut || len(versions) != 1 || cut && lasted > time.Minute {
					t.Errorf("%v after %s, %d versions", signed, lasted, len(versions))
				}
			})
		})
	}
}
