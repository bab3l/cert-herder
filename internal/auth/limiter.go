package auth

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	loginWindow = 15 * time.Minute
	// Per username and address together, so one attacker cannot lock a user out from elsewhere.
	maxFailuresPerUser = 10
	// Per address over all usernames. Higher, because a reverse proxy makes many users share one.
	maxFailuresPerAddr = 100
	maxLimiterEntries  = 10000
)

// LoginLimiter slows password guessing. Counts are kept in memory, so each replica has its own.
type LoginLimiter struct {
	mu  sync.Mutex
	m   map[string]*loginCount
	now func() time.Time
}

type loginCount struct {
	n     int
	reset time.Time
}

// NewLoginLimiter returns an empty limiter.
func NewLoginLimiter() *LoginLimiter {
	return &LoginLimiter{m: map[string]*loginCount{}, now: time.Now}
}

// Attempt records a login attempt and reports whether it may proceed. Attempts are counted
// before the password is checked, so parallel requests cannot exceed the limit.
func (l *LoginLimiter) Attempt(r *http.Request, username string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	addr, user := limiterKeys(r, username)
	a, u := l.get(addr), l.get(user)
	if a.n >= maxFailuresPerAddr || u.n >= maxFailuresPerUser {
		return false
	}
	a.n++
	u.n++
	return true
}

// Succeeded forgets the attempts of a user who has logged in.
func (l *LoginLimiter) Succeeded(r *http.Request, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	addr, user := limiterKeys(r, username)
	delete(l.m, user)
	if a := l.get(addr); a.n > 0 {
		a.n--
	}
}

func (l *LoginLimiter) get(key string) *loginCount {
	now := l.now()
	c, ok := l.m[key]
	if ok && now.Before(c.reset) {
		return c
	}
	if len(l.m) >= maxLimiterEntries {
		for k, v := range l.m {
			if !now.Before(v.reset) {
				delete(l.m, k)
			}
		}
	}
	c = &loginCount{reset: now.Add(loginWindow)}
	l.m[key] = c
	return c
}

func limiterKeys(r *http.Request, username string) (addr, user string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "addr:" + host, "user:" + host + "\x00" + username
}
