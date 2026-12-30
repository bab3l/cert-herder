package acmesvc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/idna"

	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

// Order says what is needed to obtain one certificate.
type Order struct {
	Certificate *domain.Certificate
	// Issuer is nil for a certificate that names an ACME CA itself.
	Issuer *domain.Issuer
	// KeyType is that of the new private key, or empty for the default.
	KeyType string
	// Key is the PEM private key to use again, or nil for a new one.
	Key []byte
	// Usage is what the certificate must be good for.
	Usage domain.Usage
	// Lifetime is what the profile asks for, or 0 to let the CA decide. ACME CAs always decide.
	Lifetime time.Duration
}

// Service obtains certificates from ACME CAs and our own ones, and writes results to the store.
type Service struct {
	Store port.Stores
	// Issuer returns the issuer for one order. The certificate says which tenant it is for; CA accounts and
	// DNS zones are never shared between tenants.
	Issuer func(context.Context, Order) (port.Issuer, error)
	// Signer returns the CA of an internal issuer. store is that of the issuer's tenant.
	Signer func(ctx context.Context, store port.TenantStore, i *domain.Issuer) (port.Signer, error)
	// Stored, if set, is called after a new version is stored.
	Stored port.VersionStored
	Wake   func() // optional; tells a local worker that a job was queued
	Advise func() // optional; asks for the CA's renewal advice on new versions soon
	Audit  *audit.Logger
	Clock  clock.Clock
	// StaleAfter is the age at which the value of an issuance lock makes it free; see lockValue. All workers must
	// agree on it. Zero uses defaultStaleAfter.
	StaleAfter time.Duration

	mu      sync.Mutex
	running map[*lock]int // the orders in progress, with the failures before each
}

const (
	defaultStaleAfter = 30 * time.Minute
	persistTimeout    = 30 * time.Second
	interruptTimeout  = 5 * time.Second
	// orderTimeout allows for slow DNS and a slow CA.
	orderTimeout = 30 * time.Minute
	// maxInterruptedWait limits the wait after an interruption, which is hardly the CA's fault.
	maxInterruptedWait = time.Hour
)

// ErrInProgress means another issuance or renewal is running for the same certificate.
var ErrInProgress = errors.New("issuance already in progress for this certificate")

func (s *Service) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// IssueACME obtains a certificate for the certificate (initial issue or operator-triggered).
func (s *Service) IssueACME(ctx context.Context, tenant domain.TenantID, id uuid.UUID) error {
	return s.runObtain(ctx, tenant, id, false, nil)
}

// RenewACME replaces the certificate, with a new private key.
func (s *Service) RenewACME(ctx context.Context, tenant domain.TenantID, id uuid.UUID) error {
	return s.runObtain(ctx, tenant, id, true, nil)
}

// RenewACMEIfDue renews only if the certificate is still due once its lock is held. It does nothing,
// without error, if another worker has renewed it or just failed. The scheduler decides from a list that may be
// out of date by the time it reaches a certificate, so the decision is repeated under the lock.
func (s *Service) RenewACMEIfDue(ctx context.Context, tenant domain.TenantID, id uuid.UUID, defaultLead time.Duration) error {
	err := s.runObtain(ctx, tenant, id, true, func(cert *domain.Certificate, latest *domain.CertificateVersion) (decision, error) {
		if !cert.RenewalEnabled || !cert.ProviderKind.Automatic() || latest == nil || latest.NeedsCSR() {
			return notDue, nil
		}
		profile, err := referred(ctx, cert.ProfileID, s.Store.Tenant(tenant).GetProfile)
		if err != nil {
			return notDue, err
		}
		c := domain.RenewalCandidate{
			CertificateID:      id,
			ProviderKind:       cert.ProviderKind,
			IssuerID:           cert.IssuerID,
			ACMEProvider:       cert.ACMEProvider,
			NotBefore:          latest.NotBefore,
			NotAfter:           latest.NotAfter,
			RenewAfter:         latest.RenewAfter,
			SunsetAt:           cert.SunsetAt,
			RenewalLeadSeconds: cert.RenewalLeadSeconds,
			NextAttemptAt:      cert.RenewalNextAttemptAt,
			VersionKind:        latest.ProviderKind,
			VersionProvider:    latest.ACMEProvider,
			VersionCreatedAt:   latest.CreatedAt,
		}
		if profile != nil {
			c.ProfileLeadSeconds = profile.RenewalLeadSeconds
		}
		if domain.ShouldRenewACME(c, s.now(), defaultLead, time.Time{}) {
			return proceed, nil
		}
		return notDue, nil
	})
	if errors.Is(err, errRevoked) {
		return nil
	}
	return err
}

// decision is the outcome of a check made while holding the certificate's lock.
type decision int

const (
	proceed     decision = iota
	notDue               // leave the certificate as it is
	alreadyDone          // an earlier run finished the work but could not record it
)

// runObtain holds the certificate's lock around one issuance. Once started, the work no longer
// depends on the caller's context: abandoning an order midway could lose a certificate the CA
// has already issued, or leave the certificate stuck in "renewing".
//
// A nil check means the caller wants the work done regardless of timing.
func (s *Service) runObtain(ctx context.Context, tenant domain.TenantID, id uuid.UUID, renew bool,
	check func(*domain.Certificate, *domain.CertificateVersion) (decision, error),
) (err error) {
	if s == nil || s.Store == nil || s.Issuer == nil {
		return fmt.Errorf("acme service not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)

	repo := s.Store.Tenant(tenant)
	lock, err := s.claim(ctx, repo, id)
	if err != nil {
		return err
	}
	// Read after claiming, so the certificate reflects any issuance that just finished.
	cert, err := repo.GetCertificate(ctx, id)
	if err != nil {
		return err
	}
	if cert == nil {
		return ErrNotFound
	}
	if lock == nil {
		return ErrInProgress
	}
	attempted := false
	failures, next := cert.RenewalFailures, cert.RenewalNextAttemptAt
	var status domain.CertificateStatus
	var notAfter time.Time
	defer func() {
		switch {
		case !attempted, errors.Is(err, port.ErrLockLost):
		case err != nil:
			failures, status = cert.RenewalFailures+1, domain.StatusFailed
			now := s.now()
			t := now.Add(domain.RenewalRetryDelay(failures, now, notAfter))
			next = &t
		default:
			failures, next = 0, nil
		}
		fctx, cancel := context.WithTimeout(ctx, persistTimeout)
		defer cancel()
		if ferr := repo.FinishRenewal(fctx, id, lock.first, status, failures, next); ferr != nil {
			err = notReleased(ctx, id, err, ferr)
		}
	}()
	if cert.Status == domain.StatusRevoked {
		return errRevoked
	}
	if !cert.ProviderKind.Automatic() {
		return ErrNotACME
	}
	latest, err := repo.GetLatestVersion(ctx, id)
	if err != nil {
		return err
	}
	if latest != nil {
		notAfter = latest.NotAfter
	}
	if check != nil {
		what, err := check(cert, latest)
		if err != nil {
			return err
		}
		switch what {
		case notDue:
			return nil
		case alreadyDone:
			attempted, status = true, domain.StatusIssued
			s.announce(ctx, cert)
			return nil
		}
	}
	profile, issuer, err := permitted(ctx, repo, cert)
	if err != nil {
		// Not counted as an attempt: only a change by someone can help, not waiting.
		status = domain.StatusFailed
		s.logFailure(ctx, cert, err)
		return err
	}
	attempted = true
	order := Order{Certificate: cert, Issuer: issuer, Usage: domain.UsageServer}
	if profile != nil {
		order.KeyType, order.Usage = profile.KeyType, profile.Usage
		if profile.LifetimeSeconds != nil {
			order.Lifetime = time.Duration(*profile.LifetimeSeconds) * time.Second
		}
	}
	if cert.ProviderKind == domain.ProviderKindACME {
		order.Usage = domain.UsageServer // ACME CAs may leave out client authentication
	}
	// Counted as a failure until it succeeds or [Service.Interrupt] is called. If the process dies, the first repeat may
	// follow at once, but a process that dies of every order must not use up what the CA allows.
	ahead, wait := cert.RenewalFailures+1, (*time.Time)(nil)
	if cert.RenewalFailures > 0 {
		now := s.now()
		t := now.Add(min(domain.RenewalRetryDelay(cert.RenewalFailures, now, notAfter), maxInterruptedWait))
		wait = &t
	}
	if err := repo.StartRenewal(ctx, id, lock.first, ahead, wait); err != nil {
		return orRevoked(err)
	}
	failures, next = ahead, wait
	defer s.track(lock, cert.RenewalFailures)()
	if !renew {
		return s.obtainSafely(ctx, repo, lock, order, nil)
	}
	if profile != nil && profile.ReuseKey && !cert.KeyExposed && latest != nil {
		// The key may have been revoked with another certificate.
		compromised, err := repo.KeyCompromised(ctx, latest.PublicKeyHash)
		if err != nil {
			s.logFailure(ctx, cert, err)
			return err
		}
		if compromised {
			return s.obtainSafely(ctx, repo, lock, order, latest)
		}
		if order.Key, err = repo.GetVersionKey(ctx, id, latest.ID); err != nil {
			s.logFailure(ctx, cert, err)
			return err
		}
	}
	return s.obtainSafely(ctx, repo, lock, order, latest)
}

// track remembers an order in progress until the returned function is called.
func (s *Service) track(l *lock, failures int) (done func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running == nil {
		s.running = map[*lock]int{}
	}
	s.running[l] = failures
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.running, l)
	}
}

// Interrupt is for a process that is about to stop although orders are in progress. They do not count as failed.
func (s *Service) Interrupt() {
	ctx, cancel := context.WithTimeout(context.Background(), interruptTimeout)
	defer cancel()
	s.mu.Lock()
	running := maps.Clone(s.running)
	s.mu.Unlock()
	for l, failures := range running {
		if err := l.repo.UncountRenewal(ctx, l.id, l.first, failures); err != nil {
			slog.WarnContext(ctx, "an order that was interrupted counts as failed", "certificate_id", l.id, "error", err)
		}
	}
}

// notReleased handles the failure to release a lock after work that ended with err. The lock ends by itself, so
// that is no reason to repeat work that succeeded.
func notReleased(ctx context.Context, id uuid.UUID, err, cause error) error {
	if err == nil {
		slog.WarnContext(ctx, "could not release the issuance lock", "certificate_id", id, "error", cause)
		return nil
	}
	return errors.Join(err, fmt.Errorf("release issuance lock: %w", cause))
}

// announce tells others about the certificate's newest version.
func (s *Service) announce(ctx context.Context, cert *domain.Certificate) {
	if s.Advise != nil {
		s.Advise()
	}
	if s.Stored == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, persistTimeout)
	defer cancel()
	if err := s.Stored(ctx, cert.TenantID, cert.ID); err != nil {
		slog.ErrorContext(ctx, "announce new version; it will be delivered later", "tenant_id", cert.TenantID, "certificate_id", cert.ID, "error", err)
	}
}

// obtainSafely turns a panic into an error, so that it counts as a failure and backs off.
func (s *Service) obtainSafely(ctx context.Context, repo port.CertificateRepository, lock *lock, order Order, replaces *domain.CertificateVersion) (err error) {
	cert := order.Certificate
	defer func() {
		if p := recover(); p != nil {
			slog.ErrorContext(ctx, "issuance panicked", "tenant_id", cert.TenantID, "certificate_id", cert.ID, "panic", p, "stack", string(debug.Stack()))
			err = errors.New("internal error")
		}
	}()
	return s.obtainLocked(ctx, repo, lock, order, replaces)
}

func (s *Service) logFailure(ctx context.Context, cert *domain.Certificate, cause error) {
	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalFail,
		ResourceType: "certificate",
		ResourceID:   cert.ID.String(),
		Details:      map[string]string{"error": cause.Error()},
	})
}

// obtainLocked replaces a version, or issues without telling the CA of an older one if replaces is nil.
func (s *Service) obtainLocked(ctx context.Context, repo port.CertificateRepository, lock *lock, order Order, replaces *domain.CertificateVersion) error {
	cert, renew := order.Certificate, replaces != nil
	id := cert.ID
	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalStart,
		ResourceType: "certificate",
		ResourceID:   id.String(),
		Details:      map[string]string{"renew": fmt.Sprint(renew), "previous_status": string(cert.Status)},
	})

	lctx, stop := lock.keep(ctx)
	defer stop()
	octx, cancel := context.WithTimeout(port.WithLock(lctx), orderTimeout)
	defer cancel()
	var issued *port.IssuedCertificate
	issuer, err := s.Issuer(octx, order)
	switch {
	case err != nil:
	case renew:
		issued, err = issuer.RenewReplacing(octx, cert, replaces.LeafPEM)
	default:
		issued, err = issuer.Issue(octx, cert)
	}
	stop()
	if err != nil && errors.Is(context.Cause(lctx), port.ErrLockLost) {
		return port.ErrLockLost
	}
	var leaf *x509.Certificate
	if err == nil {
		leaf, err = checkIssued(issued, cert.Domains, order.Usage, s.now())
	}
	if err == nil && cert.ProviderKind == domain.ProviderKindInternal {
		err = checkLifetime(leaf, order.Lifetime, s.now())
	}
	if err != nil {
		s.logFailure(ctx, cert, err)
		return err
	}

	iss := &domain.CertificateVersion{
		CertificateID: id,
		Lock:          &lock.first,
		OrderedNames:  cert.Domains,
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		LeafPEM:       issued.CertificatePEM,
		ChainPEM:      issued.ChainPEM,
		PrivateKeyPEM: issued.PrivateKeyPEM,
		NewKey:        order.Key == nil,
		ProviderKind:  cert.ProviderKind,
		IssuerID:      cert.IssuerID,
		ACMEProvider:  cert.ACMEProvider,
		CustomACMEURL: cert.CustomACMEURL,
		ChallengeType: cert.ChallengeType,
		CreatedAt:     s.now(),
	}
	if cert.IssuerID != nil && cert.ProviderKind == domain.ProviderKindACME {
		// The issuer may be changed later, but its CA must still be asked when to renew this version.
		iss.ACMEProvider, iss.CustomACMEURL = domain.ACMECustom, issued.DirectoryURL
	}
	if err := repo.InsertCertificateVersion(ctx, iss); err != nil {
		if errors.Is(err, port.ErrRevoked) {
			slog.WarnContext(ctx, "discarded a new certificate, because the certificate was revoked while the CA signed it",
				"tenant_id", cert.TenantID, "certificate_id", id, "serial", iss.Serial)
		}
		if errors.Is(err, port.ErrLockLost) {
			slog.WarnContext(ctx, "discarded a new certificate, because another worker has taken over",
				"tenant_id", cert.TenantID, "certificate_id", id, "serial", iss.Serial)
			return err
		}
		s.logFailure(ctx, cert, err)
		return orRevoked(err)
	}
	s.announce(ctx, cert)

	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditCertIssuance,
		ResourceType: "certificate",
		ResourceID:   id.String(),
		Details: map[string]string{
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339),
			"renew":     fmt.Sprint(renew),
		},
	})
	_ = s.Audit.Log(ctx, cert.TenantID, domain.AuditEvent{
		Actor:        auth.Actor(ctx),
		Action:       domain.AuditRenewalComplete,
		ResourceType: "certificate",
		ResourceID:   id.String(),
	})
	return nil
}

func orRevoked(err error) error {
	if errors.Is(err, port.ErrRevoked) {
		return errRevoked
	}
	return err
}

// clockSkew is how far our clock may be behind the CA's.
const clockSkew = time.Hour

// checkIssued returns the leaf of what the CA sent if it can be used for all the names now with its private key.
// If not, it must not replace a version that can.
func checkIssued(issued *port.IssuedCertificate, names []string, usage domain.Usage, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("the CA's answer is not usable: %w", err)
	}
	return pair.Leaf, checkLeaf(pair.Leaf, names, usage, now)
}

func checkLeaf(leaf *x509.Certificate, names []string, usage domain.Usage, now time.Time) error {
	for _, name := range names {
		// Certificates from older versions can have names in Unicode, which are ordered in this form.
		ascii, err := idna.ToASCII(name)
		if err != nil {
			return fmt.Errorf("name %q: %w", name, err)
		}
		if err := leaf.VerifyHostname(ascii); err != nil {
			return fmt.Errorf("the CA's certificate lacks a name that was ordered: %w", err)
		}
	}
	if leaf.IsCA {
		return errors.New("the CA's certificate is for a CA, which was not ordered")
	}
	if err := checkUsage(leaf, usage); err != nil {
		return err
	}
	if leaf.NotBefore.After(now.Add(clockSkew)) || !leaf.NotAfter.After(now) {
		return fmt.Errorf("the CA's certificate is valid from %s to %s, but it is now %s; check the clock",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	}
	return nil
}

// lifetimeSlack allows for a CA whose clock is ahead of ours.
const lifetimeSlack = 10 * time.Minute

// checkLifetime refuses a certificate from our own CA that is valid for longer than was ordered; 0 orders nothing.
func checkLifetime(leaf *x509.Certificate, ordered time.Duration, now time.Time) error {
	if ordered > 0 && leaf.NotAfter.After(now.Add(ordered+lifetimeSlack)) {
		return domain.InvalidError(fmt.Sprintf("the CA's certificate is valid until %s, longer than the %s that the profile asks for; "+
			"check the CA's settings and its clock", leaf.NotAfter.UTC().Format(time.RFC3339), ordered))
	}
	return nil
}

// checkUsage reports an extended key usage that is missing. A CA may permit more than was ordered.
func checkUsage(leaf *x509.Certificate, usage domain.Usage) error {
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) == 0 {
		return nil // good for everything
	}
	for _, u := range []struct {
		wanted bool
		usage  x509.ExtKeyUsage
		name   string
	}{
		{usage != domain.UsageClient, x509.ExtKeyUsageServerAuth, "server"},
		{usage != domain.UsageServer, x509.ExtKeyUsageClientAuth, "client"},
	} {
		if u.wanted && !slices.Contains(leaf.ExtKeyUsage, u.usage) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return fmt.Errorf("the CA's certificate is not for use by a TLS %s, which was ordered", u.name)
		}
	}
	return nil
}
