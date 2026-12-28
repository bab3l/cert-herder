package delivery

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
	"github.com/cert-herder/cert-herder/internal/vaultlogin"
)

// loginRetry is when to look again if a refusal could not be handled.
const loginRetry = vaultlogin.Retry

type loginGate = vaultlogin.Func

// gate is the login protection that signing shares.
func (s *Service) gate(tenant domain.TenantID, l login) loginGate {
	return vaultlogin.Gate{Now: s.now, Wake: s.wake}.For(s.store.Tenant(tenant), slog.With("tenant_id", tenant), l)
}

// loginAt returns when the destination may try to log in again after a refusal. Fixed tokens have no recorded
// attempts, and Vault does not count them, so refusals says how many there were.
func (s *Service) loginAt(ctx context.Context, st port.TenantStore, d *domain.Destination, refusals int) (time.Time, error) {
	now := s.now()
	l, _, err := loginOf(d)
	if err != nil {
		return now, err
	}
	credential, _, err := vaultlogin.Credential(ctx, st, l)
	if err != nil {
		return now, err
	}
	attempts, err := st.ListLoginAttempts(ctx)
	if err != nil {
		return now, err
	}
	role := l.Role()
	attempts = slices.DeleteFunc(attempts, func(a domain.LoginAttempt) bool { return a.Role != role })
	until, _ := vaultlogin.Next(attempts, credential, now)
	if len(attempts) == 0 && l.RoleID == "" {
		until = now.Add(vaultlogin.Delay(refusals))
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
			if a.Refusal != "" && vaultlogin.Covers(a.Credential, vaultlogin.Use(d.ID, d.Revision)) {
				return a.Refusal
			}
		}
		for _, j := range held {
			if j.SubjectID != d.ID || j.Baseline != revision(d.Revision) {
				continue
			}
			if l, _, err := loginOf(d); j.LastError == "" && err == nil && l.RoleID != "" {
				return vaultlogin.ErrTooMany.Error()
			}
			return cmp.Or(j.LastError, vaultclient.ErrLogin.Error())
		}
		return ""
	}, nil
}
