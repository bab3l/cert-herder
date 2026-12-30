// Package delivery keeps every certificate's current version at each of its destinations.
//
// The deliveries table says what is where. [Service.VersionStored] queues work for a change at once, and
// [Service.Run] regularly looks for whatever is not as it should be, so nothing depends on a hint arriving.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/clock"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
)

const (
	// DefaultInterval is the value of [Service.Interval] unless it is changed.
	DefaultInterval = 30 * time.Second
	reconcileLimit  = 1000
	// reconcileTimeout ends a search that hangs, as when the network to the database fails silently.
	reconcileTimeout = 5 * time.Minute
	// checkInterval is how often a destination is asked whether it still holds what was delivered.
	checkInterval = 6 * time.Hour
	// repairInterval is the least time between two repairs of an entry that someone keeps changing.
	repairInterval = 24 * time.Hour
	// failedPause keeps a job that broke down from being queued again at once.
	failedPause = 2 * time.Minute
	// checkRetention is short, because checks would crowd out other jobs in a certificate's list.
	checkRetention = time.Hour
	// maxAttempts never runs out: a delivery is wanted until its destination is removed.
	maxAttempts = 1 << 30
)

// ErrNothingToDeliver means that the certificate has no destinations or no version yet.
var ErrNothingToDeliver = errors.New("the certificate has no destinations, or no version to deliver yet")

// Store is the data that the service needs.
type Store interface {
	port.Stores
	port.DueDeliveries
}

// Service delivers certificates. Create it with [New].
type Service struct {
	// Wake, if set, makes the job worker look for work now.
	Wake func()
	// Interval is how often Run looks for missing deliveries. Set it before calling Run.
	Interval time.Duration
	// Outgoing limits the addresses of destinations. Set it before using the service.
	Outgoing outgoing.Policy

	store   Store
	audit   *audit.Logger
	clock   clock.Clock
	clients clients
	kick    chan struct{}
	// checksDeletedAt is used only by Run.
	checksDeletedAt time.Time
}

// New returns a service. allowHTTP permits destinations without TLS, for development.
func New(store Store, alog *audit.Logger, clk clock.Clock, allowHTTP bool) *Service {
	s := &Service{store: store, audit: alog, clock: clk, Interval: DefaultInterval, kick: make(chan struct{}, 1)}
	s.clients = clients{now: s.now, open: func(tenant domain.TenantID, l login) (connection, error) {
		return openVault(l, allowHTTP, s.Outgoing, s.gate(tenant, l))
	}}
	return s
}

// Held returns the destinations whose jobs must wait, because their server is down or has enough to do. Give
// it to the worker that runs the service's jobs: they do not wait by themselves.
func (s *Service) Held() []port.HeldDestination { return s.clients.held() }

func (s *Service) now() time.Time { return s.clock.Now().UTC() }

// VersionStored queues a delivery to each destination that does not have the current version and has not
// rejected it. It satisfies [port.VersionStored].
func (s *Service) VersionStored(ctx context.Context, tenant domain.TenantID, certificateID uuid.UUID) error {
	if s == nil {
		return nil
	}
	_, err := s.queue(ctx, tenant, certificateID, false)
	return err
}

// DeliverNow queues a delivery to every destination, including those that rejected the version. It returns
// [ErrNothingToDeliver] if there are none.
func (s *Service) DeliverNow(ctx context.Context, tenant domain.TenantID, certificateID uuid.UUID) error {
	if s == nil {
		return errors.New("delivery service not configured")
	}
	found, err := s.queue(ctx, tenant, certificateID, true)
	if err == nil && !found {
		err = ErrNothingToDeliver
	}
	return err
}

// DestinationChanged looks for work now. A new revision of a destination concerns all its certificates, and
// the store has made those that wait for another attempt due.
func (s *Service) DestinationChanged() {
	if s == nil {
		return
	}
	s.wake()
	s.look()
}

// look makes the reconciler run now.
func (s *Service) look() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Service) queue(ctx context.Context, tenant domain.TenantID, certificateID uuid.UUID, all bool) (found bool, err error) {
	st := s.store.Tenant(tenant)
	targets, err := st.ListDeliveryTargets(ctx, certificateID)
	if err != nil || len(targets) == 0 {
		return false, err
	}
	latest, err := st.GetLatestVersion(ctx, certificateID)
	if err != nil || latest == nil {
		return false, err
	}
	rows, err := st.ListDeliveries(ctx, certificateID)
	if err != nil {
		return false, err
	}
	var errs []error
	for _, t := range targets {
		if row := find(rows, latest.ID, t.DestinationID); !all && row.Applies(t) && row.State != domain.DeliveryPending {
			continue
		}
		err := st.EnqueueJob(ctx, &domain.Job{
			Kind: domain.JobDeliver, SubjectID: certificateID, TargetID: &t.DestinationID, MaxAttempts: maxAttempts, RunAt: s.now(),
			RequestedBy: auth.Actor(ctx), TraceParent: jobs.TraceParent(ctx),
		})
		// A running job looks for a newer version before it ends. If it just has, the reconciler finds out.
		if err != nil && !errors.Is(err, port.ErrJobRunning) {
			errs = append(errs, fmt.Errorf("queue delivery to %s: %w", t.DestinationID, err))
		}
	}
	s.wake()
	return true, errors.Join(errs...)
}

func (s *Service) wake() {
	if s.Wake != nil {
		s.Wake()
	}
}

func find(rows []domain.Delivery, version, destination uuid.UUID) *domain.Delivery {
	for i := range rows {
		if rows[i].VersionID == version && rows[i].DestinationID == destination {
			return &rows[i]
		}
	}
	return nil
}

// Run looks for work until ctx is cancelled. Any number of replicas may do so.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		s.reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

func (s *Service) reconcile(stop context.Context) {
	ctx, cancel := context.WithTimeout(stop, reconcileTimeout)
	defer cancel()
	now := s.now()
	for ctx.Err() == nil {
		due, err := s.store.ListDueDeliveries(ctx, now.Add(-checkInterval), now.Add(-failedPause), now.Add(-repairInterval), reconcileLimit)
		if err != nil {
			if stop.Err() == nil {
				slog.Error("look for due deliveries", "error", err)
			}
			break
		}
		queued := 0
		for _, d := range due {
			j := &domain.Job{
				Kind: domain.JobDeliver, SubjectID: d.CertificateID, TargetID: &d.DestinationID, MaxAttempts: maxAttempts, RunAt: now,
				RequestedBy: domain.ActorDelivery,
			}
			if d.Check {
				j.Kind = domain.JobDeliveryCheck
			}
			ok, err := s.store.Tenant(d.TenantID).EnqueueJobIfNone(ctx, j)
			if err != nil {
				slog.Error("queue delivery", "tenant_id", d.TenantID, "certificate_id", d.CertificateID, "destination_id", d.DestinationID, "error", err)
			} else if ok {
				queued++
			}
		}
		if queued > 0 {
			s.wake()
		}
		if queued == 0 || len(due) < reconcileLimit {
			break
		}
	}
	s.clients.prune()
	if now.Sub(s.checksDeletedAt) >= checkRetention && ctx.Err() == nil {
		s.checksDeletedAt = now
		if err := s.store.DeleteDeliveryChecks(ctx, now.Add(-checkRetention)); err != nil {
			slog.Error("delete old delivery checks", "error", err)
		}
	}
}

// Status is the state of one version at one destination.
type Status struct {
	domain.Delivery // without an ID if nothing was recorded yet
	// Current means that the certificate should be there now. The others are history.
	Current       bool
	Sequence      int64 // 0 if there is no version yet
	HasPrivateKey bool
	NextAttemptAt *time.Time
}

// List returns the current state at each destination, followed by older versions and former destinations,
// newest first.
func List(ctx context.Context, st port.TenantStore, certificateID uuid.UUID, now time.Time) ([]Status, error) {
	targets, err := st.ListDeliveryTargets(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	versions, err := st.ListVersions(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	rows, err := st.ListDeliveries(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	byID := map[uuid.UUID]domain.CertificateVersion{}
	for _, v := range versions {
		byID[v.ID] = v
	}
	var latest domain.CertificateVersion
	if len(versions) > 0 {
		latest = versions[0]
	}
	out := make([]Status, 0, len(targets)+len(rows))
	listed := map[uuid.UUID]bool{}
	for _, t := range targets {
		d := domain.Delivery{VersionID: latest.ID, DestinationID: t.DestinationID, State: domain.DeliveryPending, Path: t.Path}
		if row := find(rows, latest.ID, t.DestinationID); row != nil {
			listed[row.ID] = true
			if row.Applies(t) {
				d = *row
			}
		}
		out = append(out, current(d, t, latest, now))
	}
	for _, d := range rows {
		if !listed[d.ID] {
			v := byID[d.VersionID]
			out = append(out, Status{Delivery: d, Sequence: v.Sequence, HasPrivateKey: v.HasPrivateKey})
		}
	}
	return out, nil
}

// current adds what the waiting jobs know.
func current(d domain.Delivery, t domain.DeliveryTarget, v domain.CertificateVersion, now time.Time) Status {
	st := Status{Delivery: d, Current: true, Sequence: v.Sequence, HasPrivateKey: v.HasPrivateKey, NextAttemptAt: t.NextAttemptAt}
	switch {
	case t.LoginRetryAt != nil && d.State != domain.DeliveryFailed:
		st.NextAttemptAt = t.LoginRetryAt
		if t.LoginError != "" || d.LastError == "" {
			st.LastError = loginText(t)
		}
	case d.State == domain.DeliveryDrifted && st.NextAttemptAt == nil && d.DeliveredAt != nil:
		at := d.DeliveredAt.Add(repairInterval)
		st.NextAttemptAt = &at
	case d.State == domain.DeliveryFailed && st.NextAttemptAt == nil && d.DeliveredAt != nil && d.CheckedAt != nil:
		at := d.CheckedAt.Add(checkInterval)
		st.NextAttemptAt = &at
	}
	if st.LastError == "" {
		st.LastError = t.JobError
	}
	if st.NextAttemptAt != nil && !st.NextAttemptAt.After(now) {
		st.NextAttemptAt = nil // at any moment
	}
	return st
}

func revision(n int64) string { return strconv.FormatInt(n, 10) }
