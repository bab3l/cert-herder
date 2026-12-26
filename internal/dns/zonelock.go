package dns

import (
	"context"
	"sync"
)

// txtSet serialises edits of one TXT set and counts the challenges using each value.
type txtSet struct {
	refs int           // callers holding or waiting for the lock; guarded by txtSets
	lock chan struct{} // holds one item while locked
	uses map[string]int
}

// txtSets is shared by all solvers, because one is built for each issuance.
var txtSets = struct {
	sync.Mutex
	byName map[string]*txtSet
}{byName: map[string]*txtSet{}}

func lockTXT(ctx context.Context, key string) (*txtSet, func(), error) {
	txtSets.Lock()
	s := txtSets.byName[key]
	if s == nil {
		s = &txtSet{lock: make(chan struct{}, 1), uses: map[string]int{}}
		txtSets.byName[key] = s
	}
	s.refs++
	txtSets.Unlock()

	release := func() {
		txtSets.Lock()
		defer txtSets.Unlock()
		s.refs--
		if s.refs == 0 && len(s.uses) == 0 {
			delete(txtSets.byName, key)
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
