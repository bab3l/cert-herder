// Package vaultlogin keeps cert-herder's AppRole logins from locking a role out. Deliveries and signing share
// it, so that all logins to a role are counted together.
package vaultlogin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// Vault locks a role for 15 minutes after five refused logins, and forgets them after 15 minutes without
// one or after a login that works. Everything that uses the same role counts together, on every replica, so
// each attempt is written to the database before it is made.
const (
	FirstRetry  = 90 * time.Second
	secondRetry = 4 * time.Minute
	Retry       = 16 * time.Minute
	// MaxRefusals leaves one attempt to people who use the role themselves.
	MaxRefusals  = 4
	loginTimeout = 10 * time.Second
	// loginPoll is how often to look for the result of someone else's attempt.
	loginPoll = 200 * time.Millisecond
)

// ErrTooMany wraps [vaultclient.ErrLogin].
var ErrTooMany = fmt.Errorf("%w: earlier logins to the role were refused or not answered, and Vault could lock it after another; the next attempt waits", vaultclient.ErrLogin)

// errLoginsUnderway means that the role has no attempt left if those in progress are refused.
var errLoginsUnderway = fmt.Errorf("%w: waiting for the result of other logins to the role", vaultclient.ErrLogin)

// Func is the form of [vaultclient.Config.LoginGate].
type Func = func(context.Context) (func(error), error)

// Gate decides about logins.
type Gate struct {
	Stores port.Stores
	Now    func() time.Time
	// Wake, if set, is called when a login did not fail, because jobs may have waited for it.
	Wake func()
}

// For returns the gate for a tenant's logins with l. It reserves a login attempt, or says why there cannot be
// one now. It waits for attempts in progress if it depends on them: giving up would hold back the work, although
// the login most likely works.
func (g Gate) For(tenant domain.TenantID, l Login) Func {
	return func(ctx context.Context) (func(error), error) {
		for tries := loginTimeout / loginPoll; ; tries-- {
			done, err := g.reserve(ctx, tenant, l)
			if !errors.Is(err, errLoginsUnderway) || tries == 0 {
				return done, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(loginPoll):
			}
		}
	}
}

func (g Gate) reserve(ctx context.Context, tenant domain.TenantID, l Login) (func(error), error) {
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	st := g.Stores.Tenant(tenant)
	now := g.Now()
	a := &domain.LoginAttempt{Role: l.Role(), At: now}
	var err error
	if a.Credential, a.DestinationID, err = Credential(ctx, st, l); err != nil {
		return nil, fmt.Errorf("before a login: %w", err)
	}
	if a.Credential == "" {
		return nil, errors.New("the settings for this login have just changed")
	}
	if err := st.ReserveLogin(ctx, a, func(earlier []domain.LoginAttempt) error {
		if until, why := Next(earlier, a.Credential, now); until.After(now) {
			return why
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return func(result error) { g.done(tenant, a, result) }, nil
}

func (g Gate) done(tenant domain.TenantID, a *domain.LoginAttempt, result error) {
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	st := g.Stores.Tenant(tenant)
	var err error
	switch {
	case errors.Is(result, vaultclient.ErrLogin):
		slog.Warn("vault refused a login", "tenant_id", tenant, "used_by", a.DestinationID, "error", result)
		err = st.LoginRefused(ctx, a.ID, ErrorText(result))
	case result == nil || vaultclient.Unprocessed(result):
		err = st.LoginEnded(ctx, a, result == nil)
		if g.Wake != nil {
			g.Wake() // destinations may have waited for a login that works
		}
	default:
		// Vault may have refused it, and then it counts. So the attempt stays, until it is too old or a later one works.
		slog.Warn("no answer to a vault login; it counts as refused", "tenant_id", tenant, "used_by", a.DestinationID, "error", result)
	}
	if err != nil {
		slog.Error("record a login; it counts as refused", "tenant_id", tenant, "used_by", a.DestinationID, "error", err)
	}
}

// Next returns when the credential may be tried, given the earlier attempts at its role, newest first.
// If that is not now, why wraps [vaultclient.ErrLogin].
//
// One attempt is kept for credentials that were not tried yet. So those that are wrong cannot keep a
// corrected one waiting.
func Next(earlier []domain.LoginAttempt, credential string, now time.Time) (until time.Time, why error) {
	limit := MaxRefusals
	tries, last := 0, domain.LoginAttempt{}
	previous := now
	for _, a := range earlier {
		if !Covers(a.Credential, credential) || a.Forgiven && a.Refusal == "" {
			continue
		}
		if a.Refusal != "" || a.Unanswered(now) {
			limit = MaxRefusals - 1
		}
		if a.Refusal == "" {
			continue
		}
		if previous.Sub(a.At) > 3*Retry {
			break // a new series
		}
		if tries++; tries == 1 {
			last = a
		}
		previous = a.At
	}
	if tries > 0 {
		until = last.At.Add(max(Delay(tries), loginRound(earlier)))
		why = fmt.Errorf("%w%s", vaultclient.ErrLogin, strings.TrimPrefix(last.Refusal, vaultclient.ErrLogin.Error()))
	}

	counted, underway := []domain.LoginAttempt{}, false
	previous = now
	for _, a := range earlier {
		if a.Forgiven {
			continue
		}
		if previous.Sub(a.At) >= Retry {
			break // forgotten by then
		}
		counted = append(counted, a)
		underway = underway || (a.Refusal == "" && !a.Unanswered(now))
		previous = a.At
	}
	if len(counted) < limit {
		return until, why
	}
	at, reason := counted[0].At.Add(Retry), ErrTooMany
	if underway {
		at, reason = now.Add(loginTimeout), errLoginsUnderway
	}
	if at.After(until) {
		return at, reason
	}
	return until, why
}

// loginRound is how long it takes until each of the role's refused credentials had a turn. Those that wait for
// less would come before the others every time.
func loginRound(earlier []domain.LoginAttempt) time.Duration {
	refused := map[string]bool{}
	for _, a := range earlier {
		if a.Refusal != "" {
			refused[a.Credential] = true
		}
	}
	const turns = MaxRefusals - 1
	if len(refused) <= turns {
		return 0
	}
	return time.Duration((len(refused)+turns-1)/turns) * Retry
}

// Delay is the wait after the given number of refusals.
func Delay(refusals int) time.Duration {
	switch refusals {
	case 0, 1:
		return FirstRetry
	case 2:
		return secondRetry
	}
	return Retry
}
