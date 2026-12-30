// Package bcryptgate compares secrets with bcrypt hashes. That takes tens of milliseconds by design, and strangers can
// ask for it, so only a part of the CPUs does it at a time, few requests wait for their turn, and none for long.
package bcryptgate

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ErrBusy means that too many secrets are being compared. The caller can try again in a moment.
var ErrBusy = errors.New("too many secrets are being checked; try again in a moment")

const (
	// MaxWait is the longest time that a request waits for its turn.
	MaxWait    = 500 * time.Millisecond
	maxWaiting = 16
	// maxEach is how many requests can wait or run at a time for the same thing.
	maxEach = 4
)

// Gate has a share of the CPUs.
type Gate struct {
	slots chan struct{}

	mu      sync.Mutex
	inside  int // waiting and running
	each    map[string]int
	longest time.Duration
}

// Logins and API keys have their own shares, so that a flood of one does not stop the other.
var (
	Logins = newGate(runtime.GOMAXPROCS(0) / 4)
	Keys   = newGate(runtime.GOMAXPROCS(0) / 4)
)

func newGate(n int) *Gate {
	return &Gate{slots: make(chan struct{}, max(1, n)), each: map[string]int{}}
}

// Matches reports whether hash is that of secret. If what is not empty, few requests for the same can be under way.
func (g *Gate) Matches(ctx context.Context, what, hash, secret string) (bool, error) {
	leave, err := g.enter(ctx, what)
	if err != nil {
		return false, err
	}
	defer leave()
	began := time.Now()
	ok := bcrypt.CompareHashAndPassword([]byte(hash), []byte(secret)) == nil
	g.mu.Lock()
	defer g.mu.Unlock()
	g.longest = max(g.longest, time.Since(began))
	return ok, nil
}

// Pass waits as [Gate.Matches] does, and fails when that would, but compares nothing.
func (g *Gate) Pass(ctx context.Context) error {
	leave, err := g.enter(ctx, "")
	if err == nil {
		leave()
	}
	return err
}

// Longest returns the longest time that a comparison has taken.
func (g *Gate) Longest() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.longest
}

func (g *Gate) enter(ctx context.Context, what string) (leave func(), err error) {
	g.mu.Lock()
	full := g.inside >= cap(g.slots)+maxWaiting || (what != "" && g.each[what] >= maxEach)
	if !full {
		g.inside++
		g.each[what]++
	}
	g.mu.Unlock()
	if full {
		return nil, ErrBusy
	}
	out := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.inside--
		if g.each[what]--; g.each[what] == 0 {
			delete(g.each, what)
		}
	}
	timer := time.NewTimer(MaxWait)
	defer timer.Stop()
	select {
	case g.slots <- struct{}{}:
		return func() { <-g.slots; out() }, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = ErrBusy
	}
	out()
	return nil, err
}
