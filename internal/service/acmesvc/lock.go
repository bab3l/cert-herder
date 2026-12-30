package acmesvc

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/port"
)

const (
	// lockLease is how long a certificate's issuance lock outlasts its holder, like the lock of a job.
	lockLease   = 2 * time.Minute
	lockRenewal = 15 * time.Second
	lockCheck   = time.Second
	lockTimeout = 10 * time.Second // for one attempt to renew it
	// lockTrust is how long the holder goes on without renewing it. That is over a minute before lockLease ends,
	// so that the clocks of two replicas can differ by a minute.
	lockTrust = 50 * time.Second
)

func (s *Service) staleAfter() time.Duration {
	if s.StaleAfter > 0 {
		return s.StaleAfter
	}
	return defaultStaleAfter
}

// lockValue is the value of a lock that ends lockLease from now. Up to version 0.4.0 the value was the time when
// the work started, was never renewed, and the lock ended staleAfter later. Setting the value back keeps that
// rule, so that old and new replicas respect each other's locks. The fraction of its second is id, which
// tells holders apart.
func (s *Service) lockValue(now time.Time, id time.Duration) time.Time {
	return now.Add(lockLease - s.staleAfter()).Truncate(time.Second).Add(id)
}

// lock is the issuance lock of one certificate, held by this process.
type lock struct {
	s     *Service
	repo  port.CertificateRepository
	id    uuid.UUID
	first time.Time // the value it was taken with

	mu    sync.Mutex
	value time.Time // the last one that was certainly stored
	// When the attempt to store value began, on both clocks. While a machine is suspended, only the wall clock goes on.
	monotonic, wall time.Time
}

// claim takes the certificate's lock. It returns nil if another worker holds it.
func (s *Service) claim(ctx context.Context, repo port.CertificateRepository, id uuid.UUID) (*lock, error) {
	began, now := time.Now(), s.now()
	value := s.lockValue(now, rand.N(time.Second)) //nolint:gosec // it has to differ, not to be secret
	ok, err := repo.ClaimRenewal(ctx, id, value, now.Add(-s.staleAfter()))
	if err != nil || !ok {
		return nil, err
	}
	return &lock{s: s, repo: repo, id: id, first: value, value: value, monotonic: began, wall: now.Round(0)}, nil
}

// keep renews the lock until stop is called, which can be done more than once. The returned context ends with the
// cause [port.ErrLockLost] when another worker may take the lock.
func (l *lock) keep(ctx context.Context) (_ context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	if l.expired() {
		cancel(port.ErrLockLost)
	}
	var wg sync.WaitGroup
	// Looks at the time often, because timers stand still too while the machine is suspended.
	wg.Go(func() {
		every(ctx, lockCheck, func() {
			if l.expired() {
				cancel(port.ErrLockLost)
			}
		})
	})
	wg.Go(func() {
		every(ctx, lockRenewal, func() {
			if ok, err := l.renew(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "could not renew the issuance lock", "certificate_id", l.id, "error", err)
			} else if err == nil && !ok {
				cancel(port.ErrLockLost)
			}
		})
	})
	return ctx, func() { cancel(nil); wg.Wait() }
}

func every(ctx context.Context, d time.Duration, do func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			do()
		}
	}
}

func (l *lock) expired() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return max(time.Since(l.monotonic), l.s.now().Sub(l.wall)) >= lockTrust
}

func (l *lock) renew(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()
	began, now := time.Now(), l.s.now()
	to := l.s.lockValue(now, time.Duration(l.first.Nanosecond()))
	// If the clock was set back, others still go by the right time.
	if atLeast := l.value.Add(began.Sub(l.monotonic).Truncate(time.Second)); to.Before(atLeast) {
		to = atLeast
	}
	ok, err := l.repo.ExtendRenewal(ctx, l.id, l.first, to)
	if ok && err == nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.value, l.monotonic, l.wall = to, began, now.Round(0)
	}
	return ok, err
}
