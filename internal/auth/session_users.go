package auth

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

const (
	// recheckUser is how often the user of a session is looked up again.
	recheckUser = 30 * time.Second
	// maxUnchecked is how long sessions go on while users cannot be looked up, such as when the LDAP server is down.
	maxUnchecked = 15 * time.Minute
)

// identity is a user as they signed in. stamp changes with what they signed in with; see [ValidateCredentials].
type identity struct{ user, stamp string }

// sessionUsers ends sessions of users who were removed or changed. What it knows is kept in memory only, so after a
// restart every session is checked at its first request.
type sessionUsers struct {
	// stamp returns the present stamp of a user, or "" if they may no longer sign in.
	stamp func(ctx context.Context, user string) (string, error)

	mu   sync.Mutex
	seen map[identity]*lookup
}

type lookup struct {
	used time.Time // guarded by sessionUsers.mu

	mu        sync.Mutex // held during a lookup, so that there is one at a time
	tried, ok time.Time
}

// check reports whether the session of id may go on. An error means that this is not known.
func (s *sessionUsers) check(ctx context.Context, id identity) (bool, error) {
	if id.stamp == "" {
		return false, nil // from a version that did not store it
	}
	l := s.lookup(id)
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.tried) >= recheckUser {
		stamp, err := s.stamp(ctx, id.user)
		l.tried = time.Now()
		switch {
		case err != nil:
			slog.ErrorContext(ctx, "cannot check whether a signed-in user still exists", "error", err)
		case stamp != id.stamp:
			l.tried, l.ok = time.Time{}, time.Time{} // so that the next request checks again
			return false, nil
		default:
			l.ok = l.tried
		}
	}
	if time.Since(l.ok) >= maxUnchecked {
		return false, errors.New("the user could not be checked for too long")
	}
	return true, nil
}

func (s *sessionUsers) lookup(id identity) *lookup {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	l := s.seen[id]
	if l == nil {
		for k, old := range s.seen {
			if now.Sub(old.used) > maxUnchecked {
				delete(s.seen, k)
			}
		}
		l = &lookup{}
		if s.seen == nil {
			s.seen = map[identity]*lookup{}
		}
		s.seen[id] = l
	}
	l.used = now
	return l
}
