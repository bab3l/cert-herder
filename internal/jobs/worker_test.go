package jobs

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

// storeAndTenant is a store together with the data of its default tenant.
type storeAndTenant struct {
	*sqlstore.Store
	port.TenantStore
}

func testStore(t *testing.T) storeAndTenant {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+uuid.NewString()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	st := sqlstore.New(db, "sqlite")
	return storeAndTenant{st, st.Tenant(domain.DefaultTenant)}
}

func enqueue(t *testing.T, st storeAndTenant, maxAttempts int) *domain.Job {
	t.Helper()
	j := &domain.Job{Kind: "test", SubjectID: uuid.New(), MaxAttempts: maxAttempts, RunAt: time.Now(), RequestedBy: "alice"}
	if err := st.EnqueueJob(t.Context(), j); err != nil {
		t.Fatal(err)
	}
	return j
}

func get(t *testing.T, st storeAndTenant, id uuid.UUID) domain.Job {
	t.Helper()
	j, err := st.GetJob(t.Context(), id)
	if err != nil || j == nil {
		t.Fatalf("job %v: %v", j, err)
	}
	return *j
}

// runNext runs one job, if any is due, other than a delivery.
func (w *Worker) runNext(ctx context.Context) (bool, error) {
	p := w.pools[0]
	<-p.free
	j, err := w.claim(ctx, p)
	if j == nil {
		p.free <- struct{}{}
		return false, err
	}
	w.finish(ctx, p, j)
	return true, nil
}

func TestWorker_outcomes(t *testing.T) {
	later := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Millisecond)
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		h           Handler
		maxAttempts int
		state       domain.JobState
		attempts    int
		lastError   string
		runAt       time.Time // zero means not checked
	}{
		"success":      {func(context.Context, *domain.Job) error { return nil }, 3, domain.JobSucceeded, 1, "", time.Time{}},
		"retried":      {func(context.Context, *domain.Job) error { return boom }, 3, domain.JobQueued, 1, "boom", time.Time{}},
		"out of tries": {func(context.Context, *domain.Job) error { return boom }, 1, domain.JobFailed, 1, "boom", time.Time{}},
		"permanent":    {func(context.Context, *domain.Job) error { return Permanent(boom) }, 3, domain.JobFailed, 1, "boom", time.Time{}},
		"retry at":     {func(context.Context, *domain.Job) error { return RetryAt(boom, later) }, 3, domain.JobQueued, 1, "boom", later},
		"postponed":    {func(context.Context, *domain.Job) error { return Postpone(boom, later) }, 1, domain.JobQueued, 0, "boom", later},
		"panic":        {func(context.Context, *domain.Job) error { panic("secret") }, 3, domain.JobFailed, 1, "internal error", time.Time{}},
		"unknown kind": {nil, 3, domain.JobFailed, 1, `unknown job kind "test"`, time.Time{}},
	} {
		t.Run(name, func(t *testing.T) {
			st := testStore(t)
			j := enqueue(t, st, tc.maxAttempts)
			w := NewWorker(st, map[domain.JobKind]Handler{"test": tc.h})
			if ok, err := w.runNext(t.Context()); err != nil || !ok {
				t.Fatal(ok, err)
			}
			got := get(t, st, j.ID)
			if got.State != tc.state || got.Attempts != tc.attempts || got.LastError != tc.lastError {
				t.Fatalf("got %+v", got)
			}
			if !tc.runAt.IsZero() && !got.RunAt.Equal(tc.runAt) {
				t.Fatalf("run at %v", got.RunAt)
			}
			if got.State == domain.JobQueued && !got.RunAt.After(time.Now()) {
				t.Fatal("retried without a delay")
			}
			if (got.FinishedAt != nil) != (got.State != domain.JobQueued) {
				t.Fatalf("finished at %v", got.FinishedAt)
			}
		})
	}
}

// A worker that dies leaves its job running until the lock expires.
func TestWorker_resumesAfterCrash(t *testing.T) {
	for name, tc := range map[string]struct {
		maxAttempts int
		want        domain.JobState
	}{"attempts left": {3, domain.JobSucceeded}, "was the last attempt": {1, domain.JobFailed}} {
		t.Run(name, func(t *testing.T) {
			st := testStore(t)
			j := enqueue(t, st, tc.maxAttempts)
			now := time.Now()
			if _, err := st.ClaimJob(t.Context(), port.JobClaim{LockedBy: "dead", Now: now, Until: now.Add(-time.Second)}); err != nil {
				t.Fatal(err)
			}
			w := NewWorker(st, map[domain.JobKind]Handler{"test": func(context.Context, *domain.Job) error { return nil }})
			if ok, err := w.runNext(t.Context()); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if got := get(t, st, j.ID); got.State != tc.want {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestWorker_keepsLockWhileWorking(t *testing.T) {
	st := testStore(t)
	enqueue(t, st, 1)
	w := NewWorker(st, nil)
	w.lease = 200 * time.Millisecond
	w.handlers = map[domain.JobKind]Handler{"test": func(ctx context.Context, _ *domain.Job) error {
		time.Sleep(3 * w.lease)
		now := time.Now()
		if j, err := st.ClaimJob(ctx, port.JobClaim{LockedBy: "thief", Now: now, Until: now.Add(time.Minute)}); err != nil || j != nil {
			t.Errorf("job was taken while running: %v %v", j, err)
		}
		return nil
	}}
	if _, err := w.runNext(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestWorker_Run_wakesAndFinishesBeforeStopping(t *testing.T) {
	st := testStore(t)
	started := make(chan struct{})
	var finished atomic.Bool
	w := NewWorker(st, map[domain.JobKind]Handler{"test": func(ctx context.Context, _ *domain.Job) error {
		if auth.Actor(ctx) != "alice" {
			t.Errorf("actor %q", auth.Actor(ctx))
		}
		close(started)
		time.Sleep(100 * time.Millisecond)
		if ctx.Err() != nil {
			t.Error("job was cancelled by shutdown")
		}
		finished.Store(true)
		return nil
	}})
	w.Poll = time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { defer close(stopped); w.Run(ctx) }()
	time.Sleep(50 * time.Millisecond) // let it go idle
	j := enqueue(t, st, 1)
	w.Wake()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not wake")
	}
	cancel()
	<-stopped
	if !finished.Load() || get(t, st, j.ID).State != domain.JobSucceeded {
		t.Fatal("stopped before the job finished")
	}
}

func TestErrorText(t *testing.T) {
	got := errorText(errors.New("a\x00b" + strings.Repeat("é", maxErrorLen)))
	if len(got) > maxErrorLen || !utf8.ValidString(got) || strings.Contains(got, "\x00") || !strings.HasPrefix(got, "abé") {
		t.Fatalf("got %d bytes", len(got))
	}
}

// slowJobs lets a test see which jobs run and decide when they end.
type slowJobs struct {
	mu      sync.Mutex
	running map[domain.TenantID]int
	most    map[domain.TenantID]int
	end     chan struct{}
}

func newSlowJobs() *slowJobs {
	return &slowJobs{running: map[domain.TenantID]int{}, most: map[domain.TenantID]int{}, end: make(chan struct{})}
}

func (s *slowJobs) run(_ context.Context, j *domain.Job) error {
	s.mu.Lock()
	s.running[j.TenantID]++
	s.most[j.TenantID] = max(s.most[j.TenantID], s.running[j.TenantID])
	s.mu.Unlock()
	<-s.end
	s.mu.Lock()
	s.running[j.TenantID]--
	s.mu.Unlock()
	return nil
}

func (s *slowJobs) count(t domain.TenantID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[t]
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// Long, because the race detector makes SQLite very slow, and more so on a busy machine.
	for deadline := time.Now().Add(time.Minute); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never happened: " + what)
		}
	}
}

func TestWorker_slowJobsDoNotBlockOthers(t *testing.T) {
	st := testStore(t)
	tenant := func(name string) domain.TenantID {
		t.Helper()
		created := &domain.Tenant{Name: name}
		if err := st.CreateTenant(t.Context(), created); err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	greedy, b, c := tenant("greedy"), tenant("b"), tenant("c")
	add := func(tenant domain.TenantID, kind domain.JobKind, n int) {
		t.Helper()
		for range n {
			if err := st.Tenant(tenant).EnqueueJob(t.Context(), &domain.Job{Kind: kind, SubjectID: uuid.New(), MaxAttempts: 1, RunAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	finished := func(kind domain.JobKind) int {
		n := 0
		counts, err := st.CountJobs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range counts {
			if c.Kind == kind && c.State == domain.JobSucceeded {
				n += int(c.Total)
			}
		}
		return n
	}
	issuing, quick := newSlowJobs(), func(context.Context, *domain.Job) error { return nil }
	ctx, cancel := context.WithCancel(t.Context())
	var replicas sync.WaitGroup
	for range 2 {
		w := NewWorker(st, map[domain.JobKind]Handler{"slow": issuing.run, "quick": quick, domain.JobDeliver: quick})
		w.Poll = 20 * time.Millisecond
		replicas.Go(func() { w.Run(ctx) })
	}
	defer func() { cancel(); replicas.Wait() }()

	// One tenant alone gets half of each replica's slots.
	const total = 40
	add(greedy, "slow", total)
	eventually(t, "a single tenant uses its share", func() bool { return issuing.count(greedy) == slots })
	add(greedy, domain.JobDeliver, 3)
	eventually(t, "deliveries pass by slow issuing", func() bool { return finished(domain.JobDeliver) == 3 })
	// The others come later, with everything the first tenant wants still waiting.
	add(b, "slow", total)
	eventually(t, "a second tenant gets slots", func() bool { return issuing.count(b) >= 2 })
	add(c, "quick", 5)
	eventually(t, "a third tenant finishes its work", func() bool { return finished("quick") == 5 })

	close(issuing.end)
	eventually(t, "everything finishes", func() bool { return finished("slow") == 2*total })
	if got := issuing.most[greedy]; got > slots {
		t.Errorf("one tenant used %d of %d slots", got, 2*slots)
	}
}

// A job that had to wait for its tenant's own slots starts when one is free, not at the next poll.
func TestWorker_finishedJobMakesRoom(t *testing.T) {
	st, slow := testStore(t), newSlowJobs()
	w := NewWorker(st, map[domain.JobKind]Handler{"slow": slow.run})
	w.Poll = time.Hour
	const total = slots + 1
	for range total {
		if err := st.EnqueueJob(t.Context(), &domain.Job{Kind: "slow", SubjectID: uuid.New(), MaxAttempts: 1, RunAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	defer func() { cancel(); <-done }()
	eventually(t, "the tenant fills its share", func() bool { return slow.count(domain.DefaultTenant) == slots/2 })
	close(slow.end)
	eventually(t, "the rest runs", func() bool {
		counts, err := st.CountJobs(t.Context())
		return err == nil && len(counts) == 1 && counts[0].State == domain.JobSucceeded && counts[0].Total == total
	})
}

// Thousands of jobs can wait for one server, so waiting is not worth a warning.
func TestWorker_logsNoWarningForPostponedJobs(t *testing.T) {
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(before)
	for _, tc := range []struct {
		err  error
		warn bool
	}{{Postpone(errors.New("busy"), time.Now().Add(time.Hour)), false}, {errors.New("busy"), true}} {
		st := testStore(t)
		enqueue(t, st, 3)
		out.Reset()
		if ok, err := NewWorker(st, map[domain.JobKind]Handler{"test": func(context.Context, *domain.Job) error { return tc.err }}).runNext(t.Context()); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if got := strings.Contains(out.String(), "level=WARN"); got != tc.warn {
			t.Errorf("%v: warned %v: %s", tc.err, got, out.String())
		}
	}
}
