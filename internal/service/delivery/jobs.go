package delivery

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

const (
	jobTimeout  = 2 * time.Minute
	maxErrorLen = 1000
	// saveTimeout is for recording a result, for which a job that ran out of time still needs some.
	saveTimeout = 15 * time.Second
)

// recording returns a context for storing what happened, even if ctx has expired.
func recording(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
}

// JobHandlers returns the job kinds this service runs.
func (s *Service) JobHandlers() map[domain.JobKind]jobs.Handler {
	return map[domain.JobKind]jobs.Handler{
		domain.JobDeliver: s.deliverJob, domain.JobDeliveryCheck: s.deliverJob, domain.JobDestinationLogin: s.loginJob,
	}
}

// retryDelay is the wait after the given number of attempts.
func retryDelay(attempts int) time.Duration {
	return min(time.Minute<<min(max(attempts-1, 0), 10), time.Hour)
}

// work is one certificate at one destination, as it should be and as it was last recorded.
type work struct {
	version     *domain.CertificateVersion
	destination *domain.Destination
	target      domain.DeliveryTarget
	row         *domain.Delivery // nil if there is none for this version
}

func (w *work) same(o *work) bool {
	return w.version.ID == o.version.ID && w.target.Path == o.target.Path && w.target.DestinationRevision == o.target.DestinationRevision
}

// load returns nil if there is nothing to deliver, or no longer a wish to.
func load(ctx context.Context, st port.TenantStore, certificateID, destinationID uuid.UUID) (*work, error) {
	targets, err := st.ListDeliveryTargets(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(targets, func(t domain.DeliveryTarget) bool { return t.DestinationID == destinationID })
	if i < 0 {
		return nil, nil
	}
	w := &work{target: targets[i]}
	if w.version, err = st.GetLatestVersion(ctx, certificateID); err != nil || w.version == nil {
		return nil, err
	}
	if w.destination, err = st.GetDestination(ctx, destinationID); err != nil || w.destination == nil {
		return nil, err
	}
	w.target.DestinationRevision = w.destination.Revision
	rows, err := st.ListDeliveries(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	w.row = find(rows, w.version.ID, destinationID)
	return w, nil
}

func (s *Service) deliverJob(ctx context.Context, j *domain.Job) error {
	if j.TargetID == nil {
		return jobs.Permanent(errors.New("the job names no destination"))
	}
	ctx, cancel := context.WithTimeout(ctx, jobTimeout)
	defer cancel()
	st := s.store.Tenant(j.TenantID)
	var last *work
	var result error
	// While this job runs no other can be queued, so look again for a newer version or other settings.
	for range 5 {
		w, err := load(ctx, st, j.SubjectID, *j.TargetID)
		if err != nil && last != nil {
			break // the result counts, and the reconciler finds what is new
		}
		if err != nil {
			return s.retry(j, err)
		}
		if w == nil {
			return nil
		}
		if last != nil && w.same(last) {
			break
		}
		a := attempt{Service: s, st: st, job: j, work: w}
		result, last = a.run(ctx), w
	}
	return result
}

func (s *Service) retry(j *domain.Job, err error) error {
	return jobs.RetryAt(err, s.now().Add(retryDelay(j.Attempts)))
}

// attempt brings one destination up to date once.
type attempt struct {
	*Service
	*work
	st  port.TenantStore
	job *domain.Job
	// next is the delivery to record. It starts as the present one if that still applies.
	next   domain.Delivery
	client *client
}

func (a *attempt) run(ctx context.Context) error {
	applies := a.row.Applies(a.target)
	if applies {
		a.next = *a.row
	} else {
		a.next = domain.Delivery{
			VersionID: a.version.ID, DestinationID: a.destination.ID, State: domain.DeliveryPending,
			Path: a.target.Path, DestinationRevision: a.target.DestinationRevision,
		}
	}
	// What was rejected is only looked at if it was once there.
	check := applies && a.job.Kind == domain.JobDeliveryCheck
	failed := a.next.State == domain.DeliveryFailed
	if check && failed && a.next.DeliveredAt == nil {
		return nil
	}
	if a.target.LoginRetryAt != nil {
		if a.inPlace() || (check && failed) {
			return nil
		}
		return a.pending(ctx, loginText(a.target), nil)
	}
	var err error
	if a.client, err = a.clients.get(a.job.TenantID, a.destination); err != nil {
		return a.failed(ctx, fmt.Errorf("%w: %w", err, port.ErrRejected))
	}
	leave, wait := a.client.enter()
	if wait != nil {
		// It keeps its place in the queue. [Service.Held] prevents that it is claimed again too early.
		return jobs.Postpone(wait, a.job.RunAt)
	}
	defer leave()
	if check && (failed || a.next.State == domain.DeliveryDelivered) {
		return a.check(ctx)
	}
	return a.deliver(ctx)
}

// inPlace reports whether the version was once delivered with the present settings.
func (a *attempt) inPlace() bool {
	return a.next.State == domain.DeliveryDelivered || a.next.State == domain.DeliveryDrifted
}

func (a *attempt) save(ctx context.Context) error {
	ctx, cancel := recording(ctx)
	defer cancel()
	if err := a.st.SaveDelivery(ctx, &a.next); err != nil {
		if errors.Is(err, port.ErrBadReference) {
			return nil // the certificate was deleted
		}
		return a.retry(a.job, fmt.Errorf("record delivery: %w", err))
	}
	return nil
}

// pending records why the version is not there yet and returns result. What is known about a version that is
// in place does not change because the destination cannot be asked.
func (a *attempt) pending(ctx context.Context, text string, result error) error {
	if a.next.State == domain.DeliveryDelivered {
		return result
	}
	if a.next.State != domain.DeliveryDrifted {
		a.next.State = domain.DeliveryPending
	}
	a.next.LastError = text
	if err := a.save(ctx); err != nil {
		if result == nil {
			return err
		}
		slog.ErrorContext(ctx, "record delivery", "certificate_id", a.version.CertificateID, "destination_id", a.destination.ID, "error", err)
	}
	return result
}

// check looks for changes that others made, and undoes them.
func (a *attempt) check(ctx context.Context) error {
	held, err := a.client.Inspect(ctx, a.next.Path)
	if err != nil {
		return a.failed(ctx, err)
	}
	now := a.now()
	a.next.CheckedAt = &now
	repaired := a.next.State == domain.DeliveryDelivered && a.next.LastError != "" && a.next.DeliveredAt != nil && now.Sub(*a.next.DeliveredAt) < repairInterval
	if held.Fingerprint == a.version.Fingerprint {
		if held.Revision == a.next.Revision {
			a.next.State = domain.DeliveryDelivered
			if !repaired {
				a.next.LastError = ""
			}
			return a.save(ctx)
		}
		if !repaired {
			// The certificate is right, but other fields may not be. Delivering writes only if so.
			a.next.State = domain.DeliveryDelivered
			return a.deliver(ctx)
		}
	}
	a.next.State, a.next.LastError = domain.DeliveryDrifted, "someone changed the entry"
	if held.Revision == "" {
		a.next.LastError = "someone deleted the entry"
	}
	if repaired {
		a.next.LastError += " again after it was repaired; the next repair waits a day"
	}
	if err := a.save(ctx); err != nil || repaired {
		return err
	}
	return a.deliver(ctx)
}

func (a *attempt) deliver(ctx context.Context) error {
	req, err := a.request(ctx)
	if err != nil {
		return a.pending(ctx, "cert-herder cannot read the stored private key", a.retry(a.job, err))
	}
	state, err := a.client.Deliver(ctx, req)
	if err != nil {
		return a.failed(ctx, err)
	}
	now := a.now()
	wasThere := a.row != nil && a.row.Path == a.next.Path && (a.row.State == domain.DeliveryDelivered || a.row.State == domain.DeliveryDrifted)
	if state.Written || !wasThere {
		// Before the delivery is recorded, so that a crash between the two repeats the event rather than losing it.
		actx, cancel := recording(ctx)
		defer cancel()
		_ = a.audit.Log(actx, a.job.TenantID, domain.AuditEvent{
			Actor: auth.Actor(ctx), Action: domain.AuditStorageWrite, ResourceType: "certificate", ResourceID: a.version.CertificateID.String(),
			Details: map[string]string{
				"version_id": a.version.ID.String(), "destination_id": a.destination.ID.String(), "destination": a.destination.Name,
				"path": a.next.Path, "revision": state.Revision,
			},
		})
	}
	a.next.LastError = ""
	if state.Written && a.inPlace() {
		a.next.LastError = "someone had changed or deleted the entry; it was written again"
	}
	if state.Written || a.next.DeliveredAt == nil {
		a.next.DeliveredAt = &now
	}
	a.next.State, a.next.Revision, a.next.CheckedAt = domain.DeliveryDelivered, state.Revision, &now
	return a.save(ctx)
}

func (a *attempt) request(ctx context.Context) (port.DeliveryRequest, error) {
	v := a.version
	req := port.DeliveryRequest{
		Path: a.next.Path, CertificateID: v.CertificateID, VersionID: v.ID, Sequence: v.Sequence, Names: certificateNames(v.LeafPEM),
		NotAfter: v.NotAfter, Fingerprint: v.Fingerprint, Certificate: port.StoredCertificate{CertificatePEM: v.LeafPEM, ChainPEM: v.ChainPEM},
	}
	if !v.HasPrivateKey {
		return req, nil
	}
	key, err := a.st.GetVersionKey(ctx, v.CertificateID, v.ID)
	if err == nil && len(key) == 0 {
		err = errors.New("the private key is gone")
	}
	req.Certificate.PrivateKeyPEM = key
	return req, err
}

// failed records an error of the destination and decides when to try again.
func (a *attempt) failed(ctx context.Context, err error) error {
	text := errorText(err)
	ctx, cancel := recording(ctx)
	defer cancel()
	switch {
	case errors.Is(err, vaultclient.ErrLogin):
		if gerr := a.holdLogins(ctx); gerr != nil {
			return a.pending(ctx, text, jobs.RetryAt(errors.Join(err, gerr), a.now().Add(loginRetry)))
		}
		return a.pending(ctx, text, jobs.Permanent(err)) // the reconciler queues it once a login works
	case vaultclient.Down(err): // the pause already limits how often the server is asked
		return a.pending(ctx, text, jobs.RetryAt(err, a.now().Add(min(retryDelay(a.job.Attempts), maxPause))))
	case !errors.Is(err, port.ErrRejected):
		return a.pending(ctx, text, a.retry(a.job, err))
	}
	if errors.Is(err, storage.ErrSuperseded) {
		latest, lerr := a.st.GetLatestVersion(ctx, a.version.CertificateID)
		if lerr != nil {
			return a.retry(a.job, lerr)
		}
		if latest != nil && latest.ID != a.version.ID {
			a.next.State = domain.DeliverySuperseded
			return a.save(ctx)
		}
	}
	now := a.now()
	a.next.State, a.next.LastError, a.next.CheckedAt = domain.DeliveryFailed, text, &now
	if serr := a.save(ctx); serr != nil {
		return serr
	}
	return jobs.Permanent(err)
}

// holdLogins stops all deliveries to the destination, on every replica and across restarts, until one job
// has logged in.
func (a *attempt) holdLogins(ctx context.Context) error {
	at, err := a.loginAt(ctx, a.st, a.destination, 1)
	if err != nil {
		return err
	}
	j := &domain.Job{
		Kind: domain.JobDestinationLogin, SubjectID: a.destination.ID, MaxAttempts: maxAttempts, RunAt: at,
		RequestedBy: domain.ActorDelivery, Baseline: revision(a.destination.Revision),
	}
	ok, err := a.st.EnqueueJobIfNone(ctx, j)
	if err != nil || ok {
		return err
	}
	w, err := load(ctx, a.st, a.version.CertificateID, a.destination.ID)
	if err != nil || w == nil || w.target.LoginRetryAt != nil {
		return err
	}
	// The job that is there belongs to the destination's old settings.
	if err := a.st.EnqueueJob(ctx, j); err != nil && !errors.Is(err, port.ErrJobRunning) {
		return err
	}
	return nil
}

// loginJob succeeds once the destination accepts our login. Reading any entry shows that.
func (s *Service) loginJob(ctx context.Context, j *domain.Job) error {
	ctx, cancel := context.WithTimeout(ctx, jobTimeout)
	defer cancel()
	st := s.store.Tenant(j.TenantID)
	d, err := st.GetDestination(ctx, j.SubjectID)
	if err != nil {
		return s.retry(j, err)
	}
	if d == nil || revision(d.Revision) != j.Baseline {
		return nil // deleted, or changed and therefore worth trying at once
	}
	path, err := st.DestinationPath(ctx, d.ID)
	if err != nil {
		return s.retry(j, err)
	}
	if path == "" {
		return nil
	}
	c, err := s.clients.get(j.TenantID, d)
	if err != nil {
		return nil //nolint:nilerr // every delivery reports this itself
	}
	leave, wait := c.enter()
	if wait != nil {
		return jobs.Postpone(wait, j.RunAt)
	}
	defer leave()
	_, err = c.Inspect(ctx, path)
	switch {
	case err == nil, errors.Is(err, port.ErrRejected): // refused for this path only, so the login works
		time.AfterFunc(time.Second, s.look) // when this job has ended, those that waited for it can go on
		return nil
	case !errors.Is(err, vaultclient.ErrLogin):
		return jobs.RetryAt(err, s.now().Add(time.Minute))
	}
	rctx, stop := recording(ctx)
	defer stop()
	at, aerr := s.loginAt(rctx, st, d, j.Attempts+1)
	if aerr != nil {
		at = s.now().Add(loginRetry)
	}
	return jobs.RetryAt(err, at)
}

func loginText(t domain.DeliveryTarget) string {
	if t.LoginError != "" {
		return t.LoginError
	}
	return vaultclient.ErrLogin.Error()
}

// errorText makes an error fit to store and show. Destinations already keep secrets out of their errors.
func errorText(err error) string {
	s := strings.TrimSuffix(err.Error(), ": "+port.ErrRejected.Error())
	if strings.Contains(s, "-----BEGIN") {
		return "the destination gave an error that cannot be shown"
	}
	if len(s) > maxErrorLen {
		s = s[:maxErrorLen]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

// certificateNames returns the names in the certificate itself. Those of the managed certificate can have
// changed since it was issued.
func certificateNames(leafPEM []byte) []string {
	b, _ := pem.Decode(leafPEM)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil // the destination rejects it
	}
	names := append(slices.Clone(c.DNSNames), c.EmailAddresses...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	for _, u := range c.URIs {
		names = append(names, u.String())
	}
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = []string{c.Subject.CommonName}
	}
	return names
}
