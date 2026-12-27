// Package fairslots limits how much is done at the same time, in total and for each owner, so that one
// owner cannot keep the others waiting by taking every place.
package fairslots

import (
	"context"
	"sync"
)

// Slots is a number of places.
type Slots struct {
	all   chan struct{}
	each  int
	mu    sync.Mutex
	owned map[string]*owner
}

type owner struct {
	slots chan struct{}
	users int // that hold or wait for a place
}

// New returns places of which one owner can have only some.
func New(total, each int) *Slots {
	return &Slots{all: make(chan struct{}, total), each: each, owned: map[string]*owner{}}
}

// Acquire waits for a place until ctx ends. The caller must call release when done.
func (s *Slots) Acquire(ctx context.Context, name string) (release func(), err error) {
	s.mu.Lock()
	o := s.owned[name]
	if o == nil {
		o = &owner{slots: make(chan struct{}, s.each)}
		s.owned[name] = o
	}
	o.users++
	s.mu.Unlock()
	leave := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if o.users--; o.users == 0 {
			delete(s.owned, name)
		}
	}
	// The owner's own places come first, so that those who wait for them take none from others.
	select {
	case o.slots <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	select {
	case s.all <- struct{}{}:
	case <-ctx.Done():
		<-o.slots
		leave()
		return nil, ctx.Err()
	}
	return func() { <-s.all; <-o.slots; leave() }, nil
}
