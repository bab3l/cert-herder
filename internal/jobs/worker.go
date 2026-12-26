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
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

const (
	lease        = 2 * time.Minute
	concurrency  = 4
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
type Worker struct {
	repo     port.JobRunner
	handlers map[domain.JobKind]Handler
	wake     chan struct{}
	id       string
	lease    time.Duration
	poll     time.Duration
}

// NewWorker returns a worker for the given job kinds.
func NewWorker(repo port.JobRunner, handlers map[domain.JobKind]Handler) *Worker {
	return &Worker{
		repo: repo, handlers: handlers, wake: make(chan struct{}, 1), id: uuid.NewString(),
		lease: lease, poll: pollInterval,
	}
}

// Wake makes an idle worker look for jobs now instead of at the next poll.
func (w *Worker) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Run processes jobs until ctx is cancelled, then waits for the ones already started.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range concurrency {
		wg.Go(func() { w.loop(ctx) })
	}
	wg.Wait()
}

func (w *Worker) loop(ctx context.Context) {
	for ctx.Err() == nil {
		found, err := w.runNext(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Error("claim job", "error", err)
		}
		if found {
			continue
		}
		select {
		case <-ctx.Done():
		case <-w.wake:
		case <-time.After(w.poll):
		}
	}
}

func (w *Worker) runNext(ctx context.Context) (bool, error) {
	now := time.Now()
	// The lock name is unique per claim, so a worker that lost its lock cannot release a later one.
	// Not cancelled by shutdown: a claim made but not read back would block the job for a while.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	defer cancel()
	j, err := w.repo.ClaimJob(cctx, w.id+"/"+uuid.NewString(), now, now.Add(w.lease))
	if err != nil || j == nil {
		return false, err
	}
	w.Wake() // there may be more work for another goroutine
	w.run(context.WithoutCancel(ctx), j)
	return true, nil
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

	stop := w.keepLease(ctx, j)
	err := w.handle(auth.WithActor(ctx, j.RequestedBy), j)
	stop()

	settle(j, err, time.Now().UTC())
	lg := slog.With("job_id", j.ID, "kind", j.Kind, "tenant_id", j.TenantID, "subject_id", j.SubjectID, "attempt", j.Attempts, "state", j.State)
	if err != nil {
		span.SetStatus(codes.Error, j.LastError)
		lg.Warn("job attempt failed", "error", err, "next_attempt", j.RunAt)
	} else {
		lg.Info("job done")
	}
	rctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	if ok, err := w.repo.ReleaseJob(rctx, j); err != nil {
		lg.Error("store job result; the job will run again when its lock expires", "error", err)
	} else if !ok {
		lg.Warn("job was taken over by another worker")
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
			slog.Error("job panicked", "job_id", j.ID, "kind", j.Kind, "panic", p, "stack", string(debug.Stack()))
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
					slog.Warn("could not extend job lock", "job_id", ref.ID, "error", err)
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
