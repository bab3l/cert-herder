package auth

import (
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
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
	// The address comes first, so a blocked client cannot add entries by varying the username.
	a := l.get(addr)
	if a.n >= maxFailuresPerAddr {
		return false
	}
	u := l.get(user)
	if u.n >= maxFailuresPerUser {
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

// Cancel takes back an attempt whose password could not be checked.
func (l *LoginLimiter) Cancel(r *http.Request, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	addr, user := limiterKeys(r, username)
	for _, key := range []string{addr, user} {
		if c := l.get(key); c.n > 0 {
			c.n--
		}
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
		// Still full: someone is using many addresses, which these limits do not stop anyway.
		// Starting over keeps memory bounded.
		if len(l.m) >= maxLimiterEntries {
			clear(l.m)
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
	// One IPv6 customer usually controls a whole /64.
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && !ip.Is4In6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			host = p.String()
		}
	}
	// Hashing keeps keys small whatever the client sends.
	sum := sha256.Sum256([]byte(username))
	return "addr:" + host, "user:" + host + ":" + string(sum[:])
}
