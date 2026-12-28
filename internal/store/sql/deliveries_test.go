package sqlstore

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_deliveries(t *testing.T) { checkDeliveries(t, openTestDB(t)) }

// checkDeliveries runs against every supported database.
func checkDeliveries(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	dest := &domain.Destination{Name: "due", Type: domain.DestinationVaultKV, Config: []byte(`{}`)}
	must(s.CreateDestination(ctx, dest))
	newCert := func(name string) (*domain.Certificate, *domain.CertificateVersion) {
		c := &domain.Certificate{
			Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusIssued,
			Destinations: []domain.CertificateDestination{{ID: dest.ID, Path: name}},
		}
		must(s.CreateCertificate(ctx, c))
		v := &domain.CertificateVersion{CertificateID: c.ID}
		must(s.InsertCertificateVersion(ctx, v))
		return c, v
	}
	cert, v1 := newCert("due")

	// One row that cannot be read must not hide the others.
	for _, q := range []string{
		`INSERT INTO certificates (tenant_id, id, name, provider_kind, status, domains_json, source, key_exposed, renewal_enabled, created_at, updated_at)
			SELECT tenant_id, 'broken', 'broken', provider_kind, status, domains_json, source, key_exposed, renewal_enabled, created_at, updated_at FROM certificates WHERE id = ?`,
		`INSERT INTO certificate_versions (tenant_id, id, certificate_id, sequence, not_before, not_after, leaf_pem, chain_pem, private_key_pem, provider_kind, fingerprint, serial, created_at)
			SELECT tenant_id, 'broken', 'broken', 1, not_before, not_after, '', '', '', provider_kind, '', '', created_at FROM certificate_versions WHERE certificate_id = ?`,
		`INSERT INTO certificate_destinations (tenant_id, certificate_id, destination_id, path)
			SELECT tenant_id, 'broken', destination_id, 'broken' FROM certificate_destinations WHERE certificate_id = ?`,
	} {
		_, err := s.db.ExecContext(ctx, s.db.Rebind(q), cert.ID.String())
		must(err)
	}

	// due returns whether the certificate is due, and whether only for a check.
	due := func(id uuid.UUID) (found, check bool) {
		t.Helper()
		list, err := s.ListDueDeliveries(ctx, now.Add(-6*time.Hour), now.Add(-time.Minute), now.Add(-24*time.Hour), 100)
		must(err)
		for _, d := range list {
			if d.CertificateID == id {
				if d.DestinationID != dest.ID || d.TenantID != domain.DefaultTenant {
					t.Fatalf("got %+v", d)
				}
				return true, d.Check
			}
		}
		return false, false
	}
	want := func(what string, found, check bool) {
		t.Helper()
		if f, c := due(cert.ID); f != found || c != check {
			t.Errorf("%s: due %v, only a check %v", what, f, c)
		}
	}
	summary := func(want domain.DeliveryState) {
		t.Helper()
		all, err := s.DeliverySummaries(ctx, &cert.ID)
		must(err)
		if len(all) != 1 || all[0] != (domain.DeliverySummary{CertificateID: cert.ID, State: want}) {
			t.Errorf("summary %+v, want %s", all, want)
		}
	}
	want("never attempted", true, false)
	summary(domain.DeliveryPending)

	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	row := &domain.Delivery{VersionID: v1.ID, DestinationID: dest.ID, Path: "due", DestinationRevision: dest.Revision}
	save := func(state domain.DeliveryState, delivered, checked *time.Time) {
		t.Helper()
		row.State, row.DeliveredAt, row.CheckedAt = state, delivered, checked
		must(s.SaveDelivery(ctx, row))
	}
	save(domain.DeliveryPending, nil, nil)
	want("pending", true, false)
	save(domain.DeliveryFailed, nil, ago(9*time.Hour))
	want("rejected", false, false)
	save(domain.DeliveryFailed, ago(9*time.Hour), ago(time.Hour))
	want("rejected later", false, false)
	save(domain.DeliveryFailed, ago(9*time.Hour), ago(7*time.Hour))
	want("rejected later, not looked at for long", true, true)
	summary(domain.DeliveryFailed)
	save(domain.DeliveryDelivered, ago(9*time.Hour), ago(time.Hour))
	want("delivered", false, false)
	summary(domain.DeliveryDelivered)
	save(domain.DeliveryDelivered, ago(9*time.Hour), ago(7*time.Hour))
	want("not looked at for long", true, true)
	save(domain.DeliveryDrifted, ago(23*time.Hour), ago(time.Hour))
	want("drifted soon after a delivery", false, false)
	save(domain.DeliveryDrifted, ago(25*time.Hour), ago(time.Hour))
	want("drifted", true, false)

	// Old settings, even after a refusal.
	save(domain.DeliveryFailed, nil, nil)
	cert.Destinations[0].Path = "elsewhere"
	must(s.UpdateCertificate(ctx, cert))
	want("new path", true, false)
	row.Path = "elsewhere"
	save(domain.DeliveryFailed, nil, nil)
	want("new path rejected", false, false)
	must(s.UpdateDestination(ctx, dest))
	want("new settings", true, false)
	summary(domain.DeliveryPending)
	row.DestinationRevision = dest.Revision
	save(domain.DeliveryPending, nil, nil)

	// Jobs.
	job := &domain.Job{Kind: domain.JobDeliver, SubjectID: cert.ID, TargetID: &dest.ID, MaxAttempts: 1, RunAt: now}
	must(s.EnqueueJob(ctx, job))
	want("queued", false, false)
	claimed, err := s.ClaimJob(ctx, port.JobClaim{Delivery: true, LockedBy: "w", Now: now, Until: now.Add(time.Minute)})
	must(err)
	want("running", false, false)
	claimed.State, claimed.FinishedAt, claimed.LastError = domain.JobFailed, &now, "broke"
	_, err = s.ReleaseJob(ctx, claimed)
	must(err)
	want("just broken down", false, false)
	now = now.Add(2 * time.Minute)
	want("broken down a while ago", true, false)

	// While a login is refused, nothing goes there, unless the settings have changed since.
	login := &domain.Job{Kind: domain.JobDestinationLogin, SubjectID: dest.ID, MaxAttempts: 1, RunAt: now.Add(time.Hour), Baseline: "1"}
	must(s.EnqueueJob(ctx, login))
	want("login refused for old settings", true, false)
	login.Baseline = "2"
	must(s.EnqueueJob(ctx, login))
	want("login refused", false, false)
	targets, err := s.ListDeliveryTargets(ctx, cert.ID)
	must(err)
	if len(targets) != 1 || targets[0].Path != "elsewhere" || targets[0].DestinationRevision != 2 || targets[0].NextAttemptAt != nil ||
		targets[0].LoginRetryAt == nil || !targets[0].LoginRetryAt.Equal(login.RunAt) {
		t.Errorf("targets %+v", targets)
	}
	if path, err := s.DestinationPath(ctx, dest.ID); err != nil || path == "" {
		t.Errorf("path %q %v", path, err)
	}
	if path, err := s.DestinationPath(ctx, uuid.New()); err != nil || path != "" {
		t.Errorf("path of nothing: %q %v", path, err)
	}

	// Older versions. What is in place counts as delivered until it is replaced.
	other, w1 := newCert("other")
	insert := func() *domain.CertificateVersion {
		v := &domain.CertificateVersion{CertificateID: other.ID}
		must(s.InsertCertificateVersion(ctx, v))
		return v
	}
	put := func(v *domain.CertificateVersion, state domain.DeliveryState) {
		must(s.SaveDelivery(ctx, &domain.Delivery{VersionID: v.ID, DestinationID: dest.ID, Path: "other", DestinationRevision: 2, State: state, LastError: "x"}))
	}
	states := func(want ...domain.DeliveryState) {
		t.Helper()
		list, err := s.ListDeliveries(ctx, other.ID)
		must(err)
		got := map[uuid.UUID]domain.DeliveryState{}
		for _, d := range list {
			got[d.VersionID] = d.State
		}
		versions, err := s.ListVersions(ctx, other.ID)
		must(err)
		for i, w := range want {
			if g := got[versions[i].ID]; g != w {
				t.Errorf("version %d is %q, want %q", versions[i].Sequence, g, w)
			}
		}
	}
	put(w1, domain.DeliveryDelivered)
	w2 := insert()
	put(w2, domain.DeliveryFailed)
	states(domain.DeliveryFailed, domain.DeliveryDelivered)
	w3 := insert()
	put(w3, domain.DeliveryPending)
	states(domain.DeliveryPending, domain.DeliverySuperseded, domain.DeliveryDelivered)
	put(w3, domain.DeliveryDelivered)
	put(w1, domain.DeliveryDelivered) // a worker that comes late
	states(domain.DeliveryDelivered, domain.DeliverySuperseded, domain.DeliverySuperseded)
	if err := s.SaveDelivery(ctx, &domain.Delivery{VersionID: uuid.New(), DestinationID: dest.ID, State: domain.DeliveryPending}); !errors.Is(err, port.ErrBadReference) {
		t.Errorf("unknown version: %v", err)
	}

	counts, err := s.CountDeliveries(ctx)
	must(err)
	total := map[domain.DeliveryCount]bool{}
	for _, c := range counts {
		total[c] = true
	}
	if !total[domain.DeliveryCount{State: domain.DeliveryPending, Total: 2}] || !total[domain.DeliveryCount{State: domain.DeliveryDelivered, Total: 1}] || len(counts) != 2 {
		t.Errorf("counts %+v", counts)
	}

	// Only finished checks are deleted early.
	for _, kind := range []domain.JobKind{domain.JobDeliveryCheck, domain.JobDeliver} {
		target := uuid.New() // no login is refused there
		j := &domain.Job{Kind: kind, SubjectID: uuid.New(), TargetID: &target, MaxAttempts: 1, RunAt: now}
		must(s.EnqueueJob(ctx, j))
		c, err := s.ClaimJob(ctx, port.JobClaim{Delivery: true, LockedBy: "w", Now: now, Until: now.Add(time.Minute)})
		must(err)
		c.State, c.FinishedAt = domain.JobSucceeded, &now
		_, err = s.ReleaseJob(ctx, c)
		must(err)
		must(s.DeleteDeliveryChecks(ctx, now))
		if got, err := s.GetJob(ctx, j.ID); err != nil || got == nil {
			t.Errorf("%s: deleted too early, %v", kind, err)
		}
		must(s.DeleteDeliveryChecks(ctx, now.Add(time.Second)))
		if got, err := s.GetJob(ctx, j.ID); err != nil || (got == nil) != (kind == domain.JobDeliveryCheck) {
			t.Errorf("%s: %+v %v", kind, got, err)
		}
	}
}

func TestStore_loginAttempts(t *testing.T) { checkLoginAttempts(t, openTestDB(t)) }

func checkLoginAttempts(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	role, now := uuid.New(), time.Now().UTC().Truncate(time.Millisecond)
	full := errors.New("full")
	limit := func(earlier []domain.LoginAttempt) error {
		if len(earlier) >= 4 {
			return full
		}
		return nil
	}
	// However many ask at once, each sees the reservations before its own.
	var mu sync.Mutex
	var got []*domain.LoginAttempt
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			a := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: "a", At: now}
			err := s.ReserveLogin(ctx, a, limit)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				got = append(got, a)
			} else if !errors.Is(err, full) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(got) != 4 {
		t.Fatalf("%d reservations", len(got))
	}
	list := func() []domain.LoginAttempt {
		t.Helper()
		all, err := s.ListLoginAttempts(ctx)
		must(err)
		return all
	}
	must(s.LoginRefused(ctx, got[0].ID, "no", now))
	must(s.LoginEnded(ctx, got[1], false))
	must(s.LoginEnded(ctx, got[2], false))
	other := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: "b", At: now}
	must(s.ReserveLogin(ctx, other, limit))
	if n := len(list()); n != 3 {
		t.Fatalf("%d attempts", n)
	}
	other.At = now.Add(loginClocks)
	other2 := *other
	must(s.LoginEnded(ctx, other, true))
	for _, a := range list() {
		if a.Role != role || !a.At.Equal(now) || a.Forgiven != (a.ID == got[0].ID) || (a.Refusal == "no") != (a.ID == got[0].ID) {
			t.Errorf("got %+v", a)
		}
	}
	other2.Credential, other2.ID = "a", uuid.Nil
	must(s.ReserveLogin(ctx, &other2, limit))
	must(s.LoginEnded(ctx, &other2, true))
	if all := list(); len(all) != 1 || all[0].ID != got[3].ID {
		t.Errorf("left %+v", all)
	}
	// One that got no answer counts until a later login works, whether that has the same credentials or not.
	for i, credential := range []string{"a", "b"} {
		at := now.Add(time.Duration(i+1) * time.Hour)
		lost := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: "a", At: at}
		recent := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: "a", At: at.Add(59 * time.Second)}
		works := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: credential, At: at.Add(time.Minute)}
		for _, a := range []*domain.LoginAttempt{lost, recent, works} {
			must(s.ReserveLogin(ctx, a, func([]domain.LoginAttempt) error { return nil }))
		}
		must(s.LoginEnded(ctx, works, true))
		for _, a := range list() {
			if (a.ID == lost.ID && !a.Forgiven) || (a.ID == recent.ID && a.Forgiven) {
				t.Errorf("%s: got %+v", credential, a)
			}
		}
		must(s.LoginEnded(ctx, recent, false))
	}
	// A refusal recorded since the login began may have come after it, so it still counts.
	for _, credential := range []string{"a", "b"} {
		at := now.Add(150 * time.Minute)
		works := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: "a", At: at}
		before := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: credential, At: at.Add(-loginClocks)}
		during := &domain.LoginAttempt{Role: role, DestinationID: uuid.New(), Credential: credential, At: at.Add(-loginClocks)}
		for _, a := range []*domain.LoginAttempt{works, before, during} {
			must(s.ReserveLogin(ctx, a, func([]domain.LoginAttempt) error { return nil }))
		}
		must(s.LoginRefused(ctx, before.ID, "no", before.At))
		must(s.LoginRefused(ctx, during.ID, "no", at.Add(time.Second)))
		must(s.LoginEnded(ctx, works, true))
		counted := 0
		for _, a := range list() {
			if a.ID == during.ID && !a.Forgiven && (a.Credential == "") == (credential == "a") {
				counted++
			} else if a.ID == before.ID && !a.Forgiven {
				t.Errorf("%s: still counts: %+v", credential, a)
			}
		}
		if counted != 1 {
			t.Errorf("%s: a refusal during the login was forgiven", credential)
		}
		must(s.LoginEnded(ctx, during, false))
	}
	// Old ones go.
	must(s.ReserveLogin(ctx, &domain.LoginAttempt{Role: uuid.New(), Credential: "a", At: now.Add(27 * time.Hour)}, limit))
	if all := list(); len(all) != 1 || all[0].Role == role {
		t.Errorf("left %+v", all)
	}
	foreign := s.Tenant("other")
	if all, err := foreign.ListLoginAttempts(ctx); err != nil || len(all) != 0 {
		t.Errorf("another tenant sees %v %v", all, err)
	}
}

// The error of a login with a destination's old secret says nothing about the new one.
func TestStore_heldDeliveries(t *testing.T) { checkHeldDeliveries(t, openTestDB(t)) }

// checkHeldDeliveries shows which jobs a worker gets while some destinations have to wait.
func checkHeldDeliveries(t *testing.T, s testStore) {
	t.Helper()
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Millisecond)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var dests []*domain.Destination
	for _, name := range []string{"dead", "busy", "refused", "fine"} {
		d := &domain.Destination{Name: name, Type: domain.DestinationVaultKV, Config: []byte("{}")}
		must(s.CreateDestination(ctx, d))
		dests = append(dests, d)
		for i := range 3 {
			must(s.EnqueueJob(ctx, &domain.Job{
				Kind: domain.JobDeliver, SubjectID: uuid.New(), TargetID: &d.ID, MaxAttempts: 9, RunAt: now.Add(time.Duration(len(dests)*10+i) * time.Millisecond),
			}))
		}
	}
	dead, busy, refused, fine := dests[0], dests[1], dests[2], dests[3]
	login := func(d *domain.Destination, at time.Time) *domain.Job {
		return &domain.Job{Kind: domain.JobDestinationLogin, SubjectID: d.ID, MaxAttempts: 9, RunAt: at, Baseline: fmt.Sprint(d.Revision)}
	}
	must(s.EnqueueJob(ctx, login(dead, now.Add(-time.Second)))) // before the deliveries that an update wakes
	must(s.EnqueueJob(ctx, login(refused, now.Add(time.Hour))))
	held := []port.HeldDestination{{ID: dead.ID, Revision: dead.Revision}, {ID: busy.ID, Revision: busy.Revision}}
	later := now.Add(time.Second)
	claim := func() *domain.Job {
		t.Helper()
		j, err := s.ClaimJob(ctx, port.JobClaim{Delivery: true, Held: held, LockedBy: uuid.NewString(), Now: later, Until: later.Add(time.Hour)})
		must(err)
		return j
	}
	want := func(d *domain.Destination) {
		t.Helper()
		if j := claim(); j == nil || j.TargetID == nil || *j.TargetID != d.ID {
			t.Fatalf("got %+v, want a delivery to %s", j, d.Name)
		}
	}
	want(fine)
	must(s.UpdateDestination(ctx, dead)) // the settings that had to wait are gone
	if j := claim(); j == nil || j.Kind != domain.JobDestinationLogin || j.SubjectID != dead.ID {
		t.Fatalf("got %+v, want the login", j)
	}
	want(dead)
	want(dead)
	want(dead)
	must(s.UpdateDestination(ctx, refused)) // not before, as both could get the same time
	want(refused)
	want(refused)
	want(refused)
	want(fine)
	want(fine)
	if j := claim(); j != nil {
		t.Fatalf("got %+v, want nothing", j)
	}
	held = nil
	want(busy)
}

func checkLoginErrorEnds(t *testing.T, s testStore) {
	t.Helper()
	ctx, subject, now := t.Context(), uuid.New(), time.Now().UTC().Truncate(time.Millisecond)
	job := func(baseline string) *domain.Job {
		return &domain.Job{Kind: domain.JobDestinationLogin, SubjectID: subject, MaxAttempts: 9, RunAt: now, Baseline: baseline}
	}
	if err := s.EnqueueJob(ctx, job("1")); err != nil {
		t.Fatal(err)
	}
	j, err := s.ClaimJob(ctx, port.JobClaim{Delivery: true, LockedBy: "w", Now: now, Until: now.Add(time.Minute)})
	if err != nil || j == nil {
		t.Fatal(j, err)
	}
	j.State, j.LastError = domain.JobQueued, "refused"
	if _, err := s.ReleaseJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ baseline, want string }{{"1", "refused"}, {"2", ""}} {
		next := job(step.baseline)
		if err := s.EnqueueJob(ctx, next); err != nil || next.ID != j.ID || next.LastError != step.want {
			t.Errorf("baseline %s: %+v %v", step.baseline, next, err)
		}
	}
}

func TestStore_loginErrorEnds(t *testing.T) { checkLoginErrorEnds(t, openTestDB(t)) }
