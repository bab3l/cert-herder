package jobs

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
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
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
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
			if _, err := st.ClaimJob(t.Context(), "dead", now, now.Add(-time.Second)); err != nil {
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
		if j, err := st.ClaimJob(ctx, "thief", now, now.Add(time.Minute)); err != nil || j != nil {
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
	w.poll = time.Hour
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
