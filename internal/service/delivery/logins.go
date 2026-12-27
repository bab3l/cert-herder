package delivery

import (
	"cmp"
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
	maxRefusals  = 4
	loginTimeout = 10 * time.Second
	// loginPoll is how often to look for the result of someone else's attempt.
	loginPoll = 200 * time.Millisecond
)

var errTooManyLogins = fmt.Errorf("%w: earlier logins to the role were refused or not answered, and Vault could lock it after another; the next attempt waits", vaultclient.ErrLogin)

// errLoginsUnderway means that the role has no attempt left if those in progress are refused.
var errLoginsUnderway = fmt.Errorf("%w: waiting for the result of other logins to the role", vaultclient.ErrLogin)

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

// gate reserves a login attempt, or says why there cannot be one now. It waits for attempts in progress if
// it depends on them: giving up would hold back the deliveries, although the login most likely works.
func (s *Service) gate(tenant domain.TenantID, l login) loginGate {
	return func(ctx context.Context) (func(error), error) {
		for tries := loginTimeout / loginPoll; ; tries-- {
			done, err := s.reserve(ctx, tenant, l)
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

func (s *Service) reserve(ctx context.Context, tenant domain.TenantID, l login) (func(error), error) {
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

func (s *Service) loginDone(tenant domain.TenantID, a *domain.LoginAttempt, result error) {
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	st := s.store.Tenant(tenant)
	var err error
	switch {
	case errors.Is(result, vaultclient.ErrLogin):
		slog.Warn("vault refused a login", "tenant_id", tenant, "destination_id", a.DestinationID, "error", result)
		err = st.LoginRefused(ctx, a.ID, errorText(result))
	case result == nil || vaultclient.Unprocessed(result):
		err = st.LoginEnded(ctx, a, result == nil)
		s.wake() // other destinations may have waited for a login that works
	default:
		// Vault may have refused it, and then it counts. So the attempt stays, until it is too old or a later one works.
		slog.Warn("no answer to a vault login; it counts as refused", "tenant_id", tenant, "destination_id", a.DestinationID, "error", result)
	}
	if err != nil {
		slog.Error("record a login; it counts as refused", "tenant_id", tenant, "destination_id", a.DestinationID, "error", err)
	}
}

// nextLogin returns when the credential may be tried, given the earlier attempts at its role, newest first.
// If that is not now, why wraps [vaultclient.ErrLogin].
//
// One attempt is kept for credentials that were not tried yet. So those that are wrong cannot keep a
// corrected one waiting.
func nextLogin(earlier []domain.LoginAttempt, credential string, now time.Time) (until time.Time, why error) {
	limit := maxRefusals
	tries, last := 0, domain.LoginAttempt{}
	previous := now
	for _, a := range earlier {
		if !covers(a.Credential, credential) || a.Forgiven && a.Refusal == "" {
			continue
		}
		if a.Refusal != "" || a.Unanswered(now) {
			limit = maxRefusals - 1
		}
		if a.Refusal == "" {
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
		until = last.At.Add(max(loginDelay(tries), loginRound(earlier)))
		why = fmt.Errorf("%w%s", vaultclient.ErrLogin, strings.TrimPrefix(last.Refusal, vaultclient.ErrLogin.Error()))
	}

	counted, underway := []domain.LoginAttempt{}, false
	previous = now
	for _, a := range earlier {
		if a.Forgiven {
			continue
		}
		if previous.Sub(a.At) >= loginRetry {
			break // forgotten by then
		}
		counted = append(counted, a)
		underway = underway || (a.Refusal == "" && !a.Unanswered(now))
		previous = a.At
	}
	if len(counted) < limit {
		return until, why
	}
	at, reason := counted[0].At.Add(loginRetry), errTooManyLogins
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
	const turns = maxRefusals - 1
	if len(refused) <= turns {
		return 0
	}
	return time.Duration((len(refused)+turns-1)/turns) * loginRetry
}

// covers reports whether the attempt used what every destination in credential still has.
func covers(attempt, credential string) bool {
	uses := strings.Split(attempt, ",")
	return !slices.ContainsFunc(strings.Split(credential, ","), func(u string) bool { return !slices.Contains(uses, u) })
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
	if len(attempts) == 0 && l.roleID == "" {
		until = now.Add(loginDelay(refusals))
	}
	if until.Before(now) {
		until = now
	}
	return until, nil
}

// LoginErrors returns a function that says why a destination's present credentials were last refused, or
// cannot be tried now, or "". They can be refused while deliveries still work, because a token outlives the
// credentials it was obtained with.
func LoginErrors(ctx context.Context, st port.TenantStore) (func(*domain.Destination) string, error) {
	attempts, err := st.ListLoginAttempts(ctx)
	if err != nil {
		return nil, err
	}
	held, err := st.ListLoginJobs(ctx)
	if err != nil {
		return nil, err
	}
	return func(d *domain.Destination) string {
		for _, a := range attempts {
			if a.Refusal != "" && covers(a.Credential, use(d)) {
				return a.Refusal
			}
		}
		for _, j := range held {
			if j.SubjectID != d.ID || j.Baseline != revision(d.Revision) {
				continue
			}
			if l, _, err := loginOf(d); j.LastError == "" && err == nil && l.roleID != "" {
				return errTooManyLogins.Error()
			}
			return cmp.Or(j.LastError, vaultclient.ErrLogin.Error())
		}
		return ""
	}, nil
}
