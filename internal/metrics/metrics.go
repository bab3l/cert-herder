// Package metrics reports numbers about the stored data: certificates, jobs and deliveries. They cover all
// tenants, and every replica reports the same ones.
package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/renewal"
)

const (
	// maxAge spares the database when several collectors ask, or anybody who can reach /metrics.
	maxAge      = 10 * time.Second
	readTimeout = 5 * time.Second
)

// Source is the data that the metrics are about.
type Source interface {
	port.SystemRepository
	CountJobs(ctx context.Context) ([]domain.JobCount, error)
	CountDueJobs(ctx context.Context, now time.Time) ([]domain.DueJobs, error)
	CountByExpiry(ctx context.Context, now time.Time) ([]domain.ExpiryCount, error)
	CountUncollected(ctx context.Context) (domain.UncollectedCount, error)
	CountPendingRevocations(ctx context.Context, now time.Time) (int64, error)
	CountAuthorities(ctx context.Context) ([]domain.AuthorityCount, error)
}

// queued are the kinds of jobs that exist, so that each always has a value.
var queued = []domain.JobKind{
	domain.JobCertIssue, domain.JobCertRenew, domain.JobCertRenewDue, domain.JobCertRevoke, domain.JobDeliver, domain.JobDeliveryCheck, domain.JobDestinationLogin,
}

type snapshot struct {
	at           time.Time
	certificates domain.CertificateStatsSnapshot
	inWindow     int64
	jobs         []domain.JobCount
	due          []domain.DueJobs
	deliveries   []domain.DeliveryCount
	expiry       []domain.ExpiryCount
	uncollected  domain.UncollectedCount
	unconfirmed  int64
	authorities  []domain.AuthorityCount
}

type reader struct {
	source Source
	policy renewal.Policy

	mu   sync.Mutex
	last *reading
}

// reading is the result of asking the database once, which everybody who waits for it shares.
type reading struct {
	done chan struct{} // closed when the rest is set
	at   time.Time
	snap *snapshot
	err  error
}

func (r *reading) usable() bool {
	select {
	case <-r.done:
		return time.Since(r.at) < maxAge
	default:
		return true
	}
}

// read also returns an earlier failure for a while, as asking again would take as long to fail.
func (r *reader) read(ctx context.Context) (*snapshot, error) {
	r.mu.Lock()
	now := r.last
	if now == nil || !now.usable() {
		now = &reading{done: make(chan struct{})}
		r.last = now
		go func() {
			defer close(now.done)
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readTimeout)
			defer cancel()
			if now.snap, now.err = r.load(ctx); now.err != nil {
				otel.Handle(fmt.Errorf("read metrics from the database: %w", now.err))
			}
			now.at = time.Now()
		}()
	}
	r.mu.Unlock()
	select {
	case <-now.done:
		return now.snap, now.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *reader) load(ctx context.Context) (*snapshot, error) {
	now := time.Now().UTC()
	s := &snapshot{at: now}
	var err error
	if s.certificates, err = r.source.AllCertificateStats(ctx); err != nil {
		return nil, err
	}
	rows, err := r.source.ListRenewalCandidates(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if domain.ShouldRenewACME(row, now, r.policy.DefaultLead, r.policy.StaleBefore(now)) {
			s.inWindow++
		}
	}
	if s.jobs, err = r.source.CountJobs(ctx); err != nil {
		return nil, err
	}
	if s.due, err = r.source.CountDueJobs(ctx, now); err != nil {
		return nil, err
	}
	if s.deliveries, err = r.source.CountDeliveries(ctx); err != nil {
		return nil, err
	}
	if s.expiry, err = r.source.CountByExpiry(ctx, now); err != nil {
		return nil, err
	}
	if s.uncollected, err = r.source.CountUncollected(ctx); err != nil {
		return nil, err
	}
	if s.unconfirmed, err = r.source.CountPendingRevocations(ctx, now); err != nil {
		return nil, err
	}
	if s.authorities, err = r.source.CountAuthorities(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Observe reports the numbers whenever metrics are collected, until stop is called. If the database cannot be
// read they are missing.
func Observe(source Source, policy renewal.Policy) (stop func()) {
	r := &reader{source: source, policy: policy}
	m := otel.Meter("cert-herder")
	var instruments []metric.Observable
	gauge := func(name, description string) metric.Int64ObservableGauge {
		g, err := m.Int64ObservableGauge(name, metric.WithDescription(description))
		if err != nil {
			otel.Handle(err)
		}
		instruments = append(instruments, g)
		return g
	}
	seconds := func(name, description string) metric.Float64ObservableGauge {
		g, err := m.Float64ObservableGauge(name, metric.WithDescription(description), metric.WithUnit("s"))
		if err != nil {
			otel.Handle(err)
		}
		instruments = append(instruments, g)
		return g
	}
	certificates := gauge("cert_herder.certificates", "Certificates, by provider kind, status, ACME provider (if any) and challenge type (if any).")
	inWindow := gauge("cert_herder.acme_in_renewal_window", "Automatically issued certificates that are due for renewal by the scheduler's rule and are not being renewed now.")
	expiry := gauge("cert_herder.certificates_by_expiry", "Current versions of certificates that are not revoked, by the time until they expire and whether they are renewed automatically or manually.")
	next := seconds("cert_herder.next_expiry.timestamp", "When the next certificate expires, as Unix time, by how it is renewed.")
	jobs := gauge("cert_herder.jobs", "Background jobs stored, by kind and state. Jobs waiting for a retry are queued.")
	due := gauge("cert_herder.jobs_due", "Jobs that could run but were not started yet, by kind.")
	oldest := seconds("cert_herder.jobs_oldest_due.age", "How long the oldest job has been waiting since it could run, by kind.")
	deliveries := gauge("cert_herder.deliveries", "Current certificate versions at their destinations, by state: delivered, pending, retrying after an error, failed or drifted.")

	uncollected := gauge("cert_herder.certificates_uncollected", "Certificates whose current version nobody has collected, although an older one was.")
	remaining := seconds("cert_herder.uncollected.min_remaining", "Time until the first collected version of an uncollected certificate expires; negative once it has.")

	unconfirmed := gauge("cert_herder.revocations_pending", "Versions of certificates that were to be revoked, but whose CA has not confirmed it, so that programs accept them until they expire.")

	caExpiry := seconds("cert_herder.ca.expiry.timestamp", "When a CA of a built-in issuer expires, as Unix time.")
	caIssued := gauge("cert_herder.ca.certificates_signed", "Certificates that a CA of a built-in issuer has signed, including those that expired.")
	crlExpiry := seconds("cert_herder.ca.crl_expiry.timestamp", "When the latest CRL of a CA expires, as Unix time. It is renewed days before.")

	registration, err := m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		s, err := r.read(ctx)
		if err != nil {
			return nil // Already reported. An error here would stop the export of all metrics.
		}
		set := metric.WithAttributes
		for _, b := range s.certificates.Breakdowns {
			o.ObserveInt64(certificates, int64(b.Count), set(attribute.String("provider_kind", b.ProviderKind), attribute.String("status", b.Status),
				attribute.String("acme_provider", b.ACMEProvider), attribute.String("challenge_type", b.ChallengeType)))
		}
		o.ObserveInt64(inWindow, s.inWindow)
		first := map[string]time.Time{}
		for _, e := range s.expiry {
			mode := "manual"
			if e.Automatic {
				mode = "automatic"
			}
			o.ObserveInt64(expiry, e.Total, set(attribute.String("expires_in", e.In), attribute.String("renewal", mode)))
			if t, ok := first[mode]; e.In != "expired" && (!ok || e.First.Before(t)) {
				first[mode] = e.First
			}
		}
		for mode, t := range first {
			o.ObserveFloat64(next, float64(t.Unix()), set(attribute.String("renewal", mode)))
		}
		for _, kind := range queued { // so that alerts see the first one
			o.ObserveInt64(jobs, 0, set(attribute.String("kind", string(kind)), attribute.String("state", string(domain.JobFailed))))
		}
		for _, j := range s.jobs {
			if j.Kind == domain.JobLoginAttempt {
				continue // not a job
			}
			o.ObserveInt64(jobs, j.Total, set(attribute.String("kind", string(j.Kind)), attribute.String("state", string(j.State))))
		}
		waiting := map[domain.JobKind]domain.DueJobs{}
		for _, d := range s.due {
			waiting[d.Kind] = d
		}
		for _, kind := range queued {
			d, k := waiting[kind], set(attribute.String("kind", string(kind)))
			age := 0.0
			if d.Total > 0 {
				age = max(s.at.Sub(d.Since).Seconds(), 0)
			}
			o.ObserveInt64(due, d.Total, k)
			o.ObserveFloat64(oldest, age, k)
		}
		o.ObserveInt64(uncollected, s.uncollected.Total)
		if s.uncollected.Total > 0 {
			o.ObserveFloat64(remaining, s.uncollected.FirstExpiry.Sub(s.at).Seconds())
		}
		o.ObserveInt64(unconfirmed, s.unconfirmed)
		for _, a := range s.authorities {
			role := "issuing"
			if a.Root {
				role = "root"
			}
			labels := set(attribute.String("authority_id", a.ID.String()), attribute.String("role", role), attribute.String("state", string(a.State)))
			o.ObserveFloat64(caExpiry, float64(a.NotAfter.Unix()), labels)
			o.ObserveInt64(caIssued, a.Issued, labels)
			if a.CRLNextUpdate != nil && a.NotAfter.After(s.at) {
				o.ObserveFloat64(crlExpiry, float64(a.CRLNextUpdate.Unix()), labels)
			}
		}
		for _, d := range s.deliveries {
			state := string(d.State)
			if d.Retrying {
				state = "retrying"
			}
			o.ObserveInt64(deliveries, d.Total, set(attribute.String("state", state)))
		}
		return nil
	}, instruments...)
	if err != nil {
		otel.Handle(err)
		return func() {}
	}
	return func() {
		if err := registration.Unregister(); err != nil {
			slog.Warn("stop metrics", "error", err)
		}
	}
}
