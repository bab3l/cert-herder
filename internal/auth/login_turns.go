package auth

import (
	"net/http"
	"time"

	"github.com/bab3l/cert-herder/internal/bcryptgate"
)

const (
	// maxPending is how many logins with one name can be under way. A refused one is until it is answered, so that a flood
	// for one name leaves the CPU to the other names.
	maxPending = 8
	// maxFamiliar bounds what is remembered of successful logins.
	maxFamiliar  = 1000
	longestDelay = 5 * time.Second
)

// Begin takes one of the few places for logins with this name, existing or not. ok is false if there is none. Where the
// user has signed in from before has its own places, so that strangers cannot take them all. Call end after the answer.
func (l *LoginLimiter) Begin(r *http.Request, username string) (end func(), ok bool) {
	if l == nil {
		return func() {}, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, place := l.keys(r, username)
	if !l.familiar[place] {
		place = "name:" + hashed(username)
	}
	if l.pending[place] >= maxPending {
		return nil, false
	}
	l.pending[place]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.pending[place]--; l.pending[place] == 0 {
			delete(l.pending, place)
		}
	}, true
}

// Delay waits until a login that began at the given time may be refused. That is the same time for every name, longer
// than a check takes, or its length would tell which names exist. It goes on if the client leaves, or that would
// free the place of [LoginLimiter.Begin].
func (l *LoginLimiter) Delay(began time.Time) {
	if l == nil || !l.delays {
		return
	}
	check := max(bcryptgate.MaxWait, 2*bcryptgate.Logins.Longest())
	time.Sleep(time.Until(began.Add(min(bcryptgate.MaxWait+check, longestDelay))))
}
