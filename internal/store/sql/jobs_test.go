package sqlstore

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_jobs(t *testing.T) {
	checkJobs(t, openTestDB(t))
}

// checkJobs runs against every supported database.
func checkJobs(t *testing.T, s testStore) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tokens := s.HTTP01Tokens()
	must(tokens.Put(ctx, "tok", "old"))
	must(tokens.Put(ctx, "tok", "answer"))
	if v, ok := tokens.Get(ctx, "tok"); !ok || v != "answer" {
		t.Fatalf("token: %q %v", v, ok)
	}
	must(tokens.Delete(ctx, "tok"))
	for _, k := range []string{"tok", strings.Repeat("x", maxHTTP01Token+1)} {
		if _, ok := tokens.Get(ctx, k); ok {
			t.Fatal("unexpected token")
		}
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	subject := uuid.New()
	newJob := func(kind domain.JobKind, at time.Time) *domain.Job {
		return &domain.Job{Kind: kind, SubjectID: subject, MaxAttempts: 3, RunAt: at, RequestedBy: "alice"}
	}

	waiting := newJob(domain.JobCertRenewDue, now.Add(time.Hour))
	ok, err := s.EnqueueJobIfNone(ctx, waiting)
	must(err)
	if !ok || waiting.State != domain.JobQueued {
		t.Fatalf("first job not queued: %+v", waiting)
	}
	ok, err = s.EnqueueJobIfNone(ctx, newJob(domain.JobCertRenewDue, now))
	must(err)
	if ok {
		t.Fatal("second job queued for the same subject")
	}
	// Each target of a subject has a job of its own. They are due later than all jobs below.
	delivered, target := uuid.New(), uuid.New()
	for _, tc := range []struct {
		target *uuid.UUID
		queued bool
	}{{nil, true}, {&target, true}, {&target, false}} {
		j := &domain.Job{Kind: domain.JobDeliver, SubjectID: delivered, TargetID: tc.target, MaxAttempts: 1, RunAt: now.Add(48 * time.Hour)}
		ok, err := s.EnqueueJobIfNone(ctx, j)
		must(err)
		if ok != tc.queued {
			t.Fatalf("job for target %v queued: %v", tc.target, ok)
		}
		if !ok {
			continue
		}
		if got, err := s.GetJob(ctx, j.ID); err != nil || (got.TargetID == nil) != (tc.target == nil) {
			t.Fatalf("stored job: %+v %v", got, err)
		}
	}
	j, err := s.ClaimJob(ctx, port.JobClaim{LockedBy: "w1", Now: now, Until: now.Add(time.Minute)})
	must(err)
	if j != nil {
		t.Fatal("claimed a job before its time")
	}

	// A request made now takes over the waiting job.
	asked := newJob(domain.JobCertIssue, now)
	asked.Baseline = "newer"
	must(s.EnqueueJob(ctx, asked))
	if asked.ID != waiting.ID || asked.Kind != domain.JobCertIssue || asked.Baseline != "newer" {
		t.Fatalf("got %+v", asked)
	}
	first, err := s.ClaimJob(ctx, port.JobClaim{LockedBy: "w1", Now: now, Until: now.Add(time.Minute)})
	must(err)
	if first == nil || first.Attempts != 1 || first.State != domain.JobRunning || first.Kind != domain.JobCertIssue {
		t.Fatalf("got %+v", first)
	}
	if err := s.EnqueueJob(ctx, newJob(domain.JobCertRenew, now)); !errors.Is(err, port.ErrJobRunning) {
		t.Fatalf("got %v", err)
	}

	// The lock is honoured until it expires, and then the first worker can no longer write.
	j, err = s.ClaimJob(ctx, port.JobClaim{LockedBy: "w2", Now: now, Until: now.Add(time.Minute)})
	must(err)
	if j != nil {
		t.Fatal("claimed a locked job")
	}
	ok, err = s.ExtendJob(ctx, first, now.Add(2*time.Minute))
	must(err)
	if !ok {
		t.Fatal("could not extend")
	}
	later := now.Add(3 * time.Minute)
	second, err := s.ClaimJob(ctx, port.JobClaim{LockedBy: "w2", Now: later, Until: later.Add(time.Minute)})
	must(err)
	if second == nil || second.ID != first.ID || second.Attempts != 2 {
		t.Fatalf("expired job not taken over: %+v", second)
	}
	first.State = domain.JobFailed
	ok, err = s.ReleaseJob(ctx, first)
	must(err)
	if ok {
		t.Fatal("a worker released a job it had lost")
	}
	if ok, err = s.ExtendJob(ctx, first, later); err != nil || ok {
		t.Fatalf("extended a lost job: %v %v", ok, err)
	}

	second.State, second.FinishedAt, second.LastError = domain.JobSucceeded, &now, ""
	ok, err = s.ReleaseJob(ctx, second)
	must(err)
	got, err := s.GetJob(ctx, second.ID)
	must(err)
	if !ok || got.State != domain.JobSucceeded || got.FinishedAt == nil || !got.FinishedAt.Equal(now) || got.LockedBy != "" {
		t.Fatalf("got %+v", got)
	}

	// The subject is free again.
	must(s.EnqueueJob(ctx, newJob(domain.JobCertRenew, now)))
	list, err := s.ListJobs(ctx, subject)
	must(err)
	if len(list) != 2 {
		t.Fatalf("got %d jobs", len(list))
	}
	n, err := s.DeleteFinishedJobs(ctx, now.Add(time.Second))
	must(err)
	if n != 1 {
		t.Fatalf("deleted %d", n)
	}
	last, err := s.ClaimJob(ctx, port.JobClaim{LockedBy: "w1", Now: now, Until: now.Add(time.Minute)})
	must(err)
	last.State, last.FinishedAt = domain.JobFailed, &now
	_, err = s.ReleaseJob(ctx, last)
	must(err)

	// Workers competing for jobs never share one.
	const total = 40
	for range total {
		must(s.EnqueueJob(ctx, &domain.Job{Kind: "test", SubjectID: uuid.New(), MaxAttempts: 1, RunAt: now, RequestedBy: "x"}))
	}
	var mu sync.Mutex
	seen := map[uuid.UUID]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for idle := 0; idle < 20; {
				j, err := s.ClaimJob(ctx, port.JobClaim{LockedBy: uuid.NewString(), Now: now, Until: now.Add(time.Hour)})
				if err != nil {
					t.Error(err)
					return
				}
				if j == nil {
					idle++
					continue
				}
				mu.Lock()
				seen[j.ID]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	for id, n := range seen {
		if n != 1 {
			t.Errorf("job %s claimed %d times", id, n)
		}
	}
	if len(seen) != total {
		t.Errorf("claimed %d of %d jobs", len(seen), total)
	}
	counts, err := s.CountJobs(ctx)
	must(err)
	found := false
	for _, c := range counts {
		found = found || c == domain.JobCount{Kind: "test", State: domain.JobRunning, Total: total}
	}
	if !found {
		t.Errorf("counts %+v", counts)
	}

	checkTurns(t, s)

	// Two callers at once, for one subject, still make one job.
	subject = uuid.New()
	ids := make([]uuid.UUID, 8)
	for i := range ids {
		wg.Go(func() {
			j := &domain.Job{Kind: domain.JobCertIssue, SubjectID: subject, MaxAttempts: 1, RunAt: now.Add(time.Hour), RequestedBy: "x"}
			if err := s.EnqueueJob(ctx, j); err != nil {
				t.Error(err)
			}
			ids[i] = j.ID
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("different jobs: %v", ids)
		}
	}
}

// checkTurns shows that tenants take turns at each sort of job.
func checkTurns(t *testing.T, s testStore) {
	t.Helper()
	ctx, at := t.Context(), time.Now().Add(-1000*time.Hour).UTC().Truncate(time.Millisecond) // before all other jobs
	a, b := &domain.Tenant{Name: "turns-a"}, &domain.Tenant{Name: "turns-b"}
	for _, tenant := range []*domain.Tenant{a, b} {
		if err := s.CreateTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	names := map[domain.TenantID]string{a.ID: "a", b.ID: "b"}
	add := func(tenant domain.TenantID, kind domain.JobKind, after time.Duration) {
		t.Helper()
		if err := s.Tenant(tenant).EnqueueJob(ctx, &domain.Job{Kind: kind, SubjectID: uuid.New(), MaxAttempts: 9, RunAt: at.Add(after)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		add(a.ID, "cert.issue", time.Duration(i))
		add(a.ID, domain.JobDeliver, time.Duration(i))
	}
	add(b.ID, "cert.issue", time.Minute)
	add(b.ID, domain.JobDeliveryCheck, time.Hour)
	now := at.Add(2 * time.Hour)
	claim := func(delivery bool, now time.Time, skip ...domain.TenantID) string {
		t.Helper()
		j, err := s.ClaimJob(ctx, port.JobClaim{
			Delivery: delivery, LockedBy: uuid.NewString(), Now: now, Until: now.Add(time.Minute),
			Skip: func(id domain.TenantID) bool { return slices.Contains(skip, id) },
		})
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			return ""
		}
		if j.Kind.IsDelivery() != delivery {
			t.Fatalf("asked for deliveries %v, got %s", delivery, j.Kind)
		}
		return names[j.TenantID]
	}
	var got []string
	for range 5 {
		got = append(got, claim(false, now))
	}
	if want := []string{"a", "b", "a", "a", ""}; !slices.Equal(got, want) {
		t.Errorf("turns %q, want %q", got, want)
	}
	if id := claim(true, now, a.ID); id != "b" {
		t.Errorf("without tenant a: got %q", id)
	}
	if id := claim(true, now, a.ID); id != "" {
		t.Errorf("without tenant a, a second time: got %q", id)
	}
	// Expired locks do not count as running, and their jobs are due again.
	later := now.Add(time.Hour)
	got = []string{claim(false, later), claim(false, later), claim(false, later)}
	if want := []string{"a", "b", "a"}; !slices.Equal(got, want) {
		t.Errorf("turns after a crash %q, want %q", got, want)
	}
}
