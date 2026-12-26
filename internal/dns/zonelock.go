package dns

import (
	"context"
	"sync"
)

// txtValue is one value of the TXT set at name.
type txtValue struct{ name, value string }

// zoneState serialises edits of one hosted zone, as Route 53 rejects a change while it processes
// another. It also counts the orders using each value: two can share an authorization, and so a value.
type zoneState struct {
	refs int           // callers holding or waiting for the lock; guarded by zoneStates
	lock chan struct{} // holds one item while locked
	uses map[txtValue]int
}

// zoneStates is shared by all solvers, because one is built for each issuance.
var zoneStates = struct {
	sync.Mutex
	byID map[string]*zoneState
}{byID: map[string]*zoneState{}}

func lockZone(ctx context.Context, id string) (*zoneState, func(), error) {
	zoneStates.Lock()
	s := zoneStates.byID[id]
	if s == nil {
		s = &zoneState{lock: make(chan struct{}, 1), uses: map[txtValue]int{}}
		zoneStates.byID[id] = s
	}
	s.refs++
	zoneStates.Unlock()

	release := func() {
		zoneStates.Lock()
		defer zoneStates.Unlock()
		s.refs--
		if s.refs == 0 && len(s.uses) == 0 {
			delete(zoneStates.byID, id)
		}
	}
	select {
	case s.lock <- struct{}{}:
		return s, func() { <-s.lock; release() }, nil
	case <-ctx.Done():
		release()
		return nil, nil, ctx.Err()
	}
}
