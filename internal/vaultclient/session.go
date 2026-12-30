package vaultclient

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/telemetry"
)

// suspicionInterval is how long to wait, after a login that did not cure a 403, before another
// login is made only on the suspicion that the token is invalid.
const suspicionInterval = time.Minute

// After a failed login no other is tried for a while, however many callers need one. A refusal
// waits longer: repeating it is pointless, and Vault locks a role out after a few.
const (
	loginPauseRefused = time.Minute
	loginPauseOther   = 5 * time.Second
	// loginPauseSpare applies while the present token still works. It is longer than the 15 minutes for
	// which Vault remembers a refusal.
	loginPauseSpare = 16 * time.Minute
	// maxHold is how long bad health can keep a login back. Something in between may never let that question through.
	maxHold = 5 * time.Minute
)

// session is one token. Sessions are replaced, never changed.
type session struct {
	token string
	// ttl is the lifetime granted at login, which renewals are compared with.
	ttl       time.Duration
	renewable bool
	// expiresAt is zero for a token that does not expire, or whose expiry is unknown.
	expiresAt time.Time
	// refreshAt is when to renew or replace the token; zero means never.
	refreshAt time.Time
}

func newSession(token string, start time.Time, ttl time.Duration, renewable bool) *session {
	s := &session{token: token, ttl: ttl, renewable: renewable}
	if ttl > 0 {
		s.expiresAt = start.Add(ttl)
		s.refreshAt = start.Add(ttl / 2)
	}
	return s
}

// refresh is a login or renewal in progress, shared by every caller that needs its result.
type refresh struct {
	done    chan struct{}
	session *session
	err     error
}

func (c *Client) session(ctx context.Context) (*session, error) {
	c.mu.Lock()
	s := c.current
	if s != nil && (s.refreshAt.IsZero() || c.now().Before(s.refreshAt)) {
		c.mu.Unlock()
		return s, nil
	}
	r := c.pending
	if r == nil {
		r = &refresh{done: make(chan struct{})}
		c.pending = r
		// Detached, so that one caller giving up does not fail the others. The HTTP client's
		// timeout still bounds it.
		go c.runRefresh(context.WithoutCancel(ctx), r, s)
	}
	c.mu.Unlock()

	select {
	case <-r.done:
		return r.session, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) runRefresh(ctx context.Context, r *refresh, old *session) {
	if c.appRole != nil {
		r.session, r.err = c.refreshAppRole(ctx, old)
	} else {
		r.session, r.err = c.refreshStatic(ctx, old)
	}
	c.mu.Lock()
	if r.err == nil {
		c.current = r.session
	}
	c.pending = nil
	c.mu.Unlock()
	close(r.done)
}

func (c *Client) refreshAppRole(ctx context.Context, old *session) (*session, error) {
	usable := old != nil && c.now().Before(old.expiresAt)
	if usable && old.renewable {
		s, err := c.renew(ctx, old)
		// Near its maximum lifetime a token is renewed for less and less time. Replace it then.
		if err == nil && s.ttl > old.ttl/2 {
			s.ttl = old.ttl
			return s, nil
		}
		if err != nil && !errors.Is(err, port.ErrRejected) {
			return c.postpone(old), nil
		}
	}
	s, err := c.login(ctx)
	if err != nil && usable {
		next := c.postpone(old)
		if errors.Is(err, ErrLogin) {
			next.refreshAt = c.now().Add(loginPauseSpare)
			if next.refreshAt.After(old.expiresAt) {
				next.refreshAt = old.expiresAt
			}
		}
		return next, nil
	}
	return s, err
}

func (c *Client) refreshStatic(ctx context.Context, old *session) (*session, error) {
	if old == nil {
		start := c.now()
		var info struct {
			TTL       int64 `json:"ttl"`
			Renewable bool  `json:"renewable"`
		}
		_, err := c.send(ctx, c.static, http.MethodGet, "auth/token/lookup-self", nil, &info)
		if err != nil && !errors.Is(err, port.ErrRejected) {
			return nil, err
		}
		// A token may be barred from looking itself up. The real request shows whether it works.
		if err != nil || !info.Renewable {
			return &session{token: c.static}, nil //nolint:nilerr // see above
		}
		return newSession(c.static, start, seconds(info.TTL), true), nil
	}
	s, err := c.renew(ctx, old)
	switch {
	case err == nil && s.ttl > old.ttl/2:
		s.ttl = old.ttl
		return s, nil
	case err != nil && !errors.Is(err, port.ErrRejected) && c.now().Before(old.expiresAt):
		return c.postpone(old), nil
	default:
		return &session{token: c.static}, nil
	}
}

// postpone keeps a token that is still valid and schedules another attempt before it expires.
func (c *Client) postpone(s *session) *session {
	next := *s
	now := c.now()
	next.refreshAt = now.Add(s.expiresAt.Sub(now) / 2)
	return &next
}

func (c *Client) login(ctx context.Context) (*session, error) {
	if c.loginErr != nil && c.now().Before(c.loginAfter) {
		return nil, c.loginErr
	}
	if err := c.hold(ctx); err != nil {
		return nil, err
	}
	done := func(error) {}
	if c.gate != nil {
		var err error
		if done, err = c.gate(ctx); err != nil {
			return nil, err
		}
	}
	s, err := c.tryLogin(ctx)
	c.heldSince = time.Time{}
	pause := loginPauseOther
	if errors.Is(err, port.ErrRejected) {
		telemetry.LoginRefused(ctx, "vault")
		err = loginError(err)
		pause = loginPauseRefused
	}
	if c.gate != nil {
		pause = 0
	}
	done(err)
	c.loginErr, c.loginAfter = err, c.now().Add(pause)
	return s, err
}

// hold returns an error if the server is down. Vault may count a login without an answer as refused, so none is
// wasted on such a server: not the first, and not another after one that had no answer.
func (c *Client) hold(ctx context.Context) error {
	first := c.loginAfter.IsZero()
	unanswered := c.loginErr != nil && !errors.Is(c.loginErr, ErrLogin) && !Unprocessed(c.loginErr)
	if !first && !unanswered {
		return nil
	}
	err := c.health(ctx)
	if err == nil {
		return nil
	}
	if c.heldSince.IsZero() {
		c.heldSince = c.now()
	}
	if c.now().Sub(c.heldSince) >= maxHold {
		return nil
	}
	return err
}

func (c *Client) tryLogin(ctx context.Context) (*session, error) {
	start := c.now()
	body := map[string]string{"role_id": c.appRole.RoleID, "secret_id": c.appRole.SecretID}
	auth, err := c.send(ctx, "", http.MethodPost, "auth/"+c.appRole.Mount+"/login", body, nil)
	if err != nil {
		return nil, err
	}
	if auth == nil || auth.ClientToken == "" {
		return nil, errors.New("vault AppRole login: response has no token")
	}
	return newSession(auth.ClientToken, start, seconds(auth.LeaseDuration), auth.Renewable), nil
}

func (c *Client) renew(ctx context.Context, s *session) (*session, error) {
	start := c.now()
	auth, err := c.send(ctx, s.token, http.MethodPost, "auth/token/renew-self", struct{}{}, nil)
	if err != nil {
		return nil, err
	}
	if auth == nil {
		return nil, errors.New("vault token renewal: unexpected response")
	}
	return newSession(s.token, start, seconds(auth.LeaseDuration), auth.Renewable), nil
}

// tokenLost decides whether a 403 means that the token is no longer valid, rather than that a
// policy denied the request, and if so drops it. Only some Vault versions say which it was. A fixed
// token cannot be replaced, so losing it is an error.
func (c *Client) tokenLost(ctx context.Context, s *session, denied error) (bool, error) {
	if c.replaced(s) {
		return true, nil
	}
	var e *Error
	certain := errors.As(denied, &e) && e.Has("invalid token")
	if !certain {
		// Vault and OpenBao answer this for every valid token, whatever its policies say. Without the
		// default policy a token may not even look itself up.
		_, err := c.send(ctx, s.token, http.MethodGet, "sys/internal/ui/mounts", nil, nil)
		switch {
		case err == nil:
			return false, nil
		case isForbidden(err):
		case errors.Is(err, port.ErrRejected):
			return false, nil // not a question this server knows; its status says nothing about the caller's path
		default:
			return false, err
		}
	}

	if c.appRole == nil {
		telemetry.LoginRefused(ctx, "vault")
		return false, loginError(denied)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || c.current.token != s.token {
		return true, nil
	}
	if !certain {
		// Something in between, such as a proxy, may forbid that too, and then every denied request ends up here.
		now := c.now()
		if !c.suspected.IsZero() && now.Sub(c.suspected) < suspicionInterval {
			return false, nil
		}
		c.suspected = now
	}
	c.current = nil
	return true, nil
}

func (c *Client) replaced(s *session) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current == nil || c.current.token != s.token
}

func seconds(n int64) time.Duration { return time.Duration(n) * time.Second }
