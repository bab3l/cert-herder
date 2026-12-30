package port

import "context"

type lockKey struct{}

// WithLock returns a context in which LockContext finds ctx, which ends with the cause [ErrLockLost] when the
// lock that the work needs is lost.
func WithLock(ctx context.Context) context.Context { return context.WithValue(ctx, lockKey{}, ctx) }

// LockContext is for work that goes on after its own context ends, as at a time limit, but not without the lock.
func LockContext(ctx context.Context) context.Context {
	if lock, ok := ctx.Value(lockKey{}).(context.Context); ok {
		return lock
	}
	return ctx
}
