// Package jobs runs background work stored in the database.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

const (
	lease        = 2 * time.Minute
	slots        = 8 // for issuing, and as many for delivering
	pollInterval = 5 * time.Second
	dbTimeout    = 30 * time.Second
	maxErrorLen  = 2000
)

// Handler does the work of one job kind. Its context is not cancelled at shutdown, and carries
// the actor who requested the job. The job says which tenant it is for. It may run more than once for the same job.
type Handler func(ctx context.Context, j *domain.Job) error

type permanentError struct{ error }

func (e permanentError) Unwrap() error { return e.error }

// Permanent marks an error that retrying cannot fix.
func Permanent(err error) error { return permanentError{err} }

type retryError struct {
	error
	at   time.Time
	free bool
}

func (e retryError) Unwrap() error { return e.error }

// RetryAt sets when to try again after err, in place of the default backoff.
func RetryAt(err error, at time.Time) error { return retryError{error: err, at: at} }

// Postpone runs the job again later without counting this attempt.
func Postpone(err error, at time.Time) error { return retryError{error: err, at: at, free: true} }

// Worker claims and runs jobs. Several workers, in one process or many, can share a database.
//
// Deliveries and all other jobs have separate slots, so that neither waits for the other.
type Worker struct {
	// Held, if set, returns the destinations that must get no deliveries now. Set it before calling Run.
	Held func() []port.HeldDestination
	// Poll is how often to look for jobs without being woken. Set it before calling Run.
	Poll time.Duration

	repo     port.JobRunner
	handlers map[domain.JobKind]Handler
	pools    []*pool
	id       string
	lease    time.Duration
}

// pool is a number of slots for one sort of job.
type pool struct {
	delivery bool
	free     chan struct{} // holds one item for each free slot
	wake     chan struct{}

	mu   sync.Mutex
	busy map[domain.TenantID]int // slots in use
}

func newPool(delivery bool) *pool {
	p := &pool{delivery: delivery, free: make(chan struct{}, slots), wake: make(chan struct{}, 1), busy: map[domain.TenantID]int{}}
	for range slots {
		p.free <- struct{}{}
	}
	return p
}

// full reports whether a tenant must leave the free slots to others. It may never use more slots than it
// leaves free, so it cannot take them all, and one that uses none can always have a free one.
func (p *pool) full(t domain.TenantID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	used := 0
	for _, n := range p.busy {
		used += n
	}
	return p.busy[t] > 0 && p.busy[t] >= slots-used
}

func (p *pool) count(t domain.TenantID, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy[t] += n; p.busy[t] == 0 {
		delete(p.busy, t)
	}
}

func (p *pool) wakeUp() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// NewWorker returns a worker for the given job kinds.
func NewWorker(repo port.JobRunner, handlers map[domain.JobKind]Handler) *Worker {
	return &Worker{
		repo: repo, handlers: handlers, pools: []*pool{newPool(false), newPool(true)}, id: uuid.NewString(),
		lease: lease, Poll: pollInterval,
	}
}

// Wake makes an idle worker look for jobs now instead of at the next poll.
func (w *Worker) Wake() {
	for _, p := range w.pools {
		p.wakeUp()
	}
}

// Run processes jobs until ctx is cancelled, then waits for the ones already started.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, p := range w.pools {
		wg.Go(func() { w.serve(ctx, p) })
	}
	wg.Wait()
}

func (w *Worker) serve(ctx context.Context, p *pool) {
	var running sync.WaitGroup
	defer running.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.free:
		}
		if ctx.Err() != nil {
			return
		}
		j, err := w.claim(ctx, p)
		if err != nil && ctx.Err() == nil {
			slog.Error("claim job", "error", err)
		}
		if j != nil {
			running.Go(func() { w.finish(ctx, p, j) })
			continue
		}
		p.free <- struct{}{}
		select {
		case <-ctx.Done():
		case <-p.wake:
		case <-time.After(w.Poll):
		}
	}
}

// claim takes a job, if there is one that may run now. The caller holds a slot for it, and must call finish.
func (w *Worker) claim(ctx context.Context, p *pool) (*domain.Job, error) {
	now := time.Now()
	// Not cancelled by shutdown: a claim made but not read back would block the job for a while.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	defer cancel()
	var held []port.HeldDestination
	if p.delivery && w.Held != nil {
		held = w.Held()
	}
	j, err := w.repo.ClaimJob(cctx, port.JobClaim{
		Delivery: p.delivery, Skip: p.full, Held: held, Now: now, Until: now.Add(w.lease),
		// Unique per claim, so a worker that lost its lock cannot release a later one.
		LockedBy: w.id + "/" + uuid.NewString(),
	})
	if err != nil || j == nil {
		return nil, err
	}
	p.count(j.TenantID, 1)
	return j, nil
}

// finish runs a claimed job and frees its slot.
func (w *Worker) finish(ctx context.Context, p *pool, j *domain.Job) {
	defer func() {
		p.count(j.TenantID, -1)
		p.free <- struct{}{}
		p.wakeUp() // the tenant may have been kept waiting
	}()
	w.run(context.WithoutCancel(ctx), j)
}

func (w *Worker) run(ctx context.Context, j *domain.Job) {
	var links []trace.Link
	if j.TraceParent != "" {
		origin := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{"traceparent": j.TraceParent})
		links = append(links, trace.LinkFromContext(origin))
	}
	ctx, span := otel.Tracer("cert-herder/jobs").Start(ctx, "job "+string(j.Kind),
		trace.WithNewRoot(), trace.WithSpanKind(trace.SpanKindConsumer), trace.WithLinks(links...),
		trace.WithAttributes(
			attribute.String("job.id", j.ID.String()),
			attribute.String("job.kind", string(j.Kind)),
			attribute.String("tenant.id", string(j.TenantID)),
			attribute.String("job.subject_id", j.SubjectID.String()),
			attribute.Int("job.attempt", j.Attempts),
		))
	defer span.End()

	began := time.Now()
	stop := w.keepLease(ctx, j)
	err := w.handle(auth.WithActor(ctx, j.RequestedBy), j)
	stop()

	telemetry.JobRan(ctx, began, string(j.Kind), result(j, err))
	settle(j, err, time.Now().UTC())
	lg := slog.With("job_id", j.ID, "kind", j.Kind, "tenant_id", j.TenantID, "subject_id", j.SubjectID, "attempt", j.Attempts, "state", j.State)
	var retry retryError
	switch {
	case errors.As(err, &retry) && retry.free:
		lg.DebugContext(ctx, "job postponed", "reason", err, "next_attempt", j.RunAt)
	case err != nil:
		telemetry.Failed(span, err)
		lg.WarnContext(ctx, "job attempt failed", "error", err, "next_attempt", j.RunAt)
	default:
		lg.InfoContext(ctx, "job done")
	}
	rctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	if ok, err := w.repo.ReleaseJob(rctx, j); err != nil {
		lg.ErrorContext(ctx, "store job result; the job will run again when its lock expires", "error", err)
	} else if !ok {
		lg.WarnContext(ctx, "job was taken over by another worker")
	}
}

// settle turns the result of an attempt into the job's next state.
func settle(j *domain.Job, err error, now time.Time) {
	j.LastError = ""
	if err == nil {
		j.State, j.FinishedAt = domain.JobSucceeded, &now
		return
	}
	j.LastError = errorText(err)
	j.RunAt = now.Add(domain.RenewalRetryDelay(j.Attempts, now, time.Time{}))
	var retry retryError
	if errors.As(err, &retry) {
		j.RunAt = retry.at
		if retry.free {
			j.Attempts--
		}
	}
	var permanent permanentError
	if errors.As(err, &permanent) || j.Attempts >= j.MaxAttempts {
		j.State, j.FinishedAt = domain.JobFailed, &now
		return
	}
	j.State = domain.JobQueued
}

// errorText limits the message and keeps it valid for PostgreSQL text columns.
func errorText(err error) string {
	s := err.Error()
	if len(s) > maxErrorLen {
		s = s[:maxErrorLen]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

func (w *Worker) handle(ctx context.Context, j *domain.Job) (err error) {
	if j.Attempts > j.MaxAttempts {
		// Only possible when the worker running the last attempt died.
		return Permanent(errors.New("the last attempt was interrupted"))
	}
	h := w.handlers[j.Kind]
	if h == nil {
		return Permanent(fmt.Errorf("unknown job kind %q", j.Kind))
	}
	defer func() {
		if p := recover(); p != nil {
			slog.ErrorContext(ctx, "job panicked", "job_id", j.ID, "kind", j.Kind, "panic", p, "stack", string(debug.Stack()))
			err = Permanent(errors.New("internal error"))
		}
	}()
	return h(ctx, j)
}

// keepLease extends the job's lock until the returned function is called.
func (w *Worker) keepLease(ctx context.Context, j *domain.Job) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	ref := domain.Job{ID: j.ID, LockedBy: j.LockedBy}
	go func() {
		defer close(done)
		t := time.NewTicker(w.lease / 4)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ectx, cancel := context.WithTimeout(ctx, w.lease/4)
				ok, err := w.repo.ExtendJob(ectx, &ref, time.Now().Add(w.lease))
				cancel()
				if ctx.Err() == nil && (err != nil || !ok) {
					slog.WarnContext(ctx, "could not extend job lock", "job_id", ref.ID, "error", err)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

// TraceParent returns the W3C trace context to store with a job, or "".
func TraceParent(ctx context.Context) string {
	c := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, c)
	return c["traceparent"]
}
