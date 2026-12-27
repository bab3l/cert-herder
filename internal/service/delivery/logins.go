package delivery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// Vault locks a role for 15 minutes after five refused logins, and forgets them after 15 minutes without
// one or after a login that works. All destinations with the same role count together, on every replica, so
// each attempt is written to the database before it is made.
const (
	firstLoginRetry  = 90 * time.Second
	secondLoginRetry = 4 * time.Minute
	loginRetry       = 16 * time.Minute
	// maxRefusals leaves one attempt to people who use the role themselves.
	maxRefusals = 4
	// loginInFlight is when an attempt without a result is taken for one that was refused.
	loginInFlight = time.Minute
	loginTimeout  = 10 * time.Second
)

var errTooManyLogins = fmt.Errorf("%w: earlier logins to the role were refused, and Vault would lock it after another; the next attempt waits", vaultclient.ErrLogin)

type loginGate = func(context.Context) (func(error), error)

// role identifies the role that Vault would lock.
func (l login) role() uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(strings.Join([]string{l.address, l.namespace, l.mount, l.roleID}, "\n")))
}

// credential returns the revisions of the destinations that use exactly this login, and one of their IDs. The
// revisions stand for the secret: when it is replaced, or someone asks for another attempt, they change.
func (l login) credential(list []domain.Destination) (credential string, id uuid.UUID) {
	var uses []string
	for i := range list {
		if other, _, err := loginOf(&list[i]); err == nil && other.role() == l.role() && other.secret == l.secret {
			uses, id = append(uses, use(&list[i])), list[i].ID
		}
	}
	slices.Sort(uses)
	return strings.Join(uses, ","), id
}

func use(d *domain.Destination) string { return d.ID.String() + ":" + revision(d.Revision) }

// gate reserves a login attempt, or says why there cannot be one now.
func (s *Service) gate(tenant domain.TenantID, l login) loginGate {
	return func(ctx context.Context) (func(error), error) {
		ctx, cancel := context.WithTimeout(ctx, loginTimeout)
		defer cancel()
		st := s.store.Tenant(tenant)
		list, err := st.ListDestinations(ctx)
		if err != nil {
			return nil, fmt.Errorf("before a login: %w", err)
		}
		now := s.now()
		a := &domain.LoginAttempt{Role: l.role(), At: now}
		if a.Credential, a.DestinationID = l.credential(list); a.Credential == "" {
			return nil, errors.New("the destination's settings have just changed")
		}
		if err := st.ReserveLogin(ctx, a, func(earlier []domain.LoginAttempt) error {
			if until, why := nextLogin(earlier, a.Credential, now); until.After(now) {
				return why
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return func(result error) { s.loginDone(tenant, a, result) }, nil
	}
}

func (s *Service) loginDone(tenant domain.TenantID, a *domain.LoginAttempt, result error) {
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	st := s.store.Tenant(tenant)
	var err error
	if errors.Is(result, vaultclient.ErrLogin) {
		slog.Warn("vault refused a login", "tenant_id", tenant, "destination_id", a.DestinationID, "error", result)
		err = st.LoginRefused(ctx, a.ID, errorText(result))
	} else {
		err = st.LoginEnded(ctx, a, result == nil)
	}
	if err != nil {
		slog.Error("record a login; it counts as refused", "tenant_id", tenant, "destination_id", a.DestinationID, "error", err)
	}
}

// nextLogin returns when the credential may be tried, given the earlier attempts at its role, newest first.
// If that is not now, why wraps [vaultclient.ErrLogin].
func nextLogin(earlier []domain.LoginAttempt, credential string, now time.Time) (until time.Time, why error) {
	refusals, unknown, previous := 0, false, now
	for _, a := range earlier {
		if a.Forgiven {
			continue
		}
		if previous.Sub(a.At) >= loginRetry {
			break // forgotten by then
		}
		refusals++
		unknown = unknown || (a.Refusal == "" && now.Sub(a.At) < loginInFlight)
		if refusals == 1 {
			until = a.At.Add(loginRetry)
		}
		previous = a.At
	}
	why = errTooManyLogins
	switch {
	case refusals < maxRefusals:
		until = time.Time{}
	case unknown:
		until = now.Add(loginTimeout)
	}

	tries, last := 0, domain.LoginAttempt{}
	previous = now
	for _, a := range earlier {
		if a.Credential != credential || a.Refusal == "" {
			continue
		}
		if previous.Sub(a.At) > 3*loginRetry {
			break // a new series
		}
		if tries++; tries == 1 {
			last = a
		}
		previous = a.At
	}
	if tries > 0 {
		if at := last.At.Add(loginDelay(tries)); at.After(until) {
			until, why = at, fmt.Errorf("%w%s", vaultclient.ErrLogin, strings.TrimPrefix(last.Refusal, vaultclient.ErrLogin.Error()))
		}
	}
	return until, why
}

// loginDelay is the wait after the given number of refusals.
func loginDelay(refusals int) time.Duration {
	switch refusals {
	case 0, 1:
		return firstLoginRetry
	case 2:
		return secondLoginRetry
	}
	return loginRetry
}

// loginAt returns when the destination may try to log in again after a refusal. Fixed tokens have no recorded
// attempts, and Vault does not count them, so refusals says how many there were.
func (s *Service) loginAt(ctx context.Context, st port.TenantStore, d *domain.Destination, refusals int) (time.Time, error) {
	now := s.now()
	l, _, err := loginOf(d)
	if err != nil {
		return now, err
	}
	list, err := st.ListDestinations(ctx)
	if err != nil {
		return now, err
	}
	attempts, err := st.ListLoginAttempts(ctx)
	if err != nil {
		return now, err
	}
	role := l.role()
	attempts = slices.DeleteFunc(attempts, func(a domain.LoginAttempt) bool { return a.Role != role })
	credential, _ := l.credential(list)
	until, _ := nextLogin(attempts, credential, now)
	if len(attempts) == 0 {
		until = now.Add(loginDelay(refusals))
	}
	if until.Before(now) {
		until = now
	}
	return until, nil
}

// LoginError returns why the destination's present credentials were last refused, or "". It can be set while
// deliveries still work, because a token outlives the credentials it was obtained with.
func LoginError(ctx context.Context, st port.TenantStore, d *domain.Destination) (string, error) {
	attempts, err := st.ListLoginAttempts(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range attempts {
		if a.Refusal != "" && slices.Contains(strings.Split(a.Credential, ","), use(d)) {
			return a.Refusal, nil
		}
	}
	return "", nil
}
