package renewal

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme"
)

const (
	// noAdviceInterval is how often to look whether a CA has begun to give advice.
	noAdviceInterval = 24 * time.Hour
	askTimeout       = 20 * time.Second
	// A round is short, so that a CA that does not answer holds nobody up for long. What a round leaves is
	// due in the next, after what has waited longer.
	caTimeout    = time.Minute
	roundTimeout = 2 * time.Minute
	casPerTenant = 4
)

// Advisor asks CAs when to renew the certificates they issued (ACME Renewal Information), and stores the
// answers for the [Scheduler]. It works apart from the scheduler because a CA can be slow to answer.
type Advisor struct {
	Repo     port.SystemRepository
	Store    port.Stores
	CA       port.RenewalAdvisor
	Interval time.Duration
	Clock    clock.Clock

	once sync.Once
	wake chan struct{}
}

func (a *Advisor) woken() chan struct{} {
	a.once.Do(func() { a.wake = make(chan struct{}, 1) })
	return a.wake
}

// Wake makes the advisor look for new versions soon.
func (a *Advisor) Wake() {
	select {
	case a.woken() <- struct{}{}:
	default:
	}
}

// Run blocks until ctx is cancelled.
func (a *Advisor) Run(ctx context.Context) {
	t := time.NewTicker(a.Interval)
	defer t.Stop()
	for {
		a.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.woken():
		}
	}
}

// round asks about every version that is due. Tenants do not wait for each other, nor does one CA of a
// tenant for another, up to a limit.
func (a *Advisor) round(ctx context.Context) {
	rows, err := a.Repo.ListRenewalCandidates(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("list certificates for renewal advice", "error", err)
		}
		return
	}
	now := a.Clock.Now()
	due := map[domain.TenantID][]domain.RenewalCandidate{}
	for _, r := range rows {
		if r.VersionProvider == "" && (r.ProviderKind == domain.ProviderKindInternal || r.VersionKind == domain.ProviderKindInternal) {
			continue // no ACME CA is involved
		}
		if (r.RenewCheckAt == nil || !now.Before(*r.RenewCheckAt)) && now.Before(r.NotAfter) && (r.SunsetAt == nil || now.Before(*r.SunsetAt)) {
			due[r.TenantID] = append(due[r.TenantID], r)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for tenant, list := range due {
		wg.Go(func() { a.askForTenant(ctx, a.Store.Tenant(tenant), list) })
	}
	wg.Wait()
}

func (a *Advisor) askForTenant(ctx context.Context, store port.TenantStore, list []domain.RenewalCandidate) {
	chosen, err := acme.Configured(ctx, store)
	if err != nil {
		slog.Error("list issuers for renewal advice", "tenant_id", store.TenantID(), "error", err)
		return
	}
	byCA := map[string][]domain.RenewalCandidate{}
	issuers := map[uuid.UUID]string{}
	for _, r := range list {
		dir, err := directory(ctx, store, r, issuers)
		if err != nil {
			// Issuing reports the same problem where people see it.
			slog.Debug("no CA to ask for renewal advice", "tenant_id", r.TenantID, "certificate_id", r.CertificateID, "error", err)
			continue
		}
		byCA[dir] = append(byCA[dir], r)
	}
	slots := make(chan struct{}, casPerTenant)
	var wg sync.WaitGroup
	for dir, rows := range byCA {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, caTimeout)
			defer cancel()
			for _, r := range longestWaiting(rows) {
				if ctx.Err() != nil {
					return
				}
				if err := a.ask(ctx, store, dir, chosen[dir], r); err != nil && ctx.Err() == nil {
					slog.Warn("no renewal advice from the CA; earlier advice or the certificate's lifetime decides", "tenant_id", r.TenantID,
						"certificate_id", r.CertificateID, "error", err)
				}
			}
		})
	}
	wg.Wait()
}

// longestWaiting sorts new versions first, and then by when they were due.
func longestWaiting(rows []domain.RenewalCandidate) []domain.RenewalCandidate {
	due := func(r domain.RenewalCandidate) int64 {
		if r.RenewCheckAt == nil {
			return 0
		}
		return r.RenewCheckAt.UnixMilli()
	}
	slices.SortFunc(rows, func(x, y domain.RenewalCandidate) int { return cmp.Compare(due(x), due(y)) })
	return rows
}

// directory returns the ACME directory of the CA that issued a version. For an imported one that is not
// known, so it is the CA from which the certificate will be renewed.
func directory(ctx context.Context, store port.TenantStore, r domain.RenewalCandidate, issuers map[uuid.UUID]string) (string, error) {
	if r.VersionProvider != "" {
		return acme.DirectoryURL(r.VersionProvider, r.VersionURL)
	}
	if r.IssuerID == nil {
		return acme.DirectoryURL(r.ACMEProvider, r.CustomACMEURL)
	}
	if dir := issuers[*r.IssuerID]; dir != "" {
		return dir, nil
	}
	issuer, err := store.GetIssuer(ctx, *r.IssuerID)
	if err != nil {
		return "", err
	}
	if issuer == nil || issuer.Type != domain.IssuerACME {
		return "", errors.New("the issuer is not an ACME CA")
	}
	c, err := issuer.ACMEConfig()
	issuers[*r.IssuerID] = c.DirectoryURL
	return c.DirectoryURL, err
}

// ask stores the CA's answer. A failure leaves earlier advice in place. chosen means that an issuer has the directory dir.
func (a *Advisor) ask(ctx context.Context, store port.TenantStore, dir string, chosen bool, r domain.RenewalCandidate) error {
	v, err := store.GetVersion(ctx, r.CertificateID, r.VersionID)
	if err != nil || v == nil {
		return err
	}
	provider := cmp.Or(r.VersionProvider, r.ACMEProvider)
	// The issuer of the version may have another directory by now, or be deleted.
	custom := provider == domain.ACMECustom && !chosen && v.IssuerID == nil
	actx, cancel := context.WithTimeout(ctx, askTimeout)
	w, err := a.CA.RenewalWindow(actx, port.Directory{URL: dir, Custom: custom}, v.LeafPEM, v.ChainPEM)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err() // not the CA's fault; ask again in the next round
	}
	after, again := v.RenewAfter, a.Clock.Now().Add(noAdviceInterval)
	var failed *acme.RenewalInfoError
	switch {
	case errors.As(err, &failed):
		again = failed.RetryAt
	case err != nil:
		again = v.NotAfter // the CA can never be asked about this version
	case w == nil:
		after = nil
	default:
		at := acme.RenewalMoment(*w, v.LeafPEM)
		after, again = &at, w.CheckAgainAt
	}
	return errors.Join(err, store.SetVersionRenewAfter(ctx, v.ID, after, &again))
}
