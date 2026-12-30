package acmesvc

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/auth"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/jobs"
	"github.com/bab3l/cert-herder/internal/port"
)

func TestService_jobs(t *testing.T) {
	now := time.Now().UTC()
	for name, tc := range map[string]struct {
		issueErr error
		want     domain.JobState
	}{"issued": {nil, domain.JobSucceeded}, "CA down": {errors.New("acme down"), domain.JobQueued}} {
		t.Run(name, func(t *testing.T) {
			st, id, issued := lockingFixture(t, now)
			woken := false
			s := &Service{
				Store: st, Clock: fixedClock{t: now}, Wake: func() { woken = true },
				Issuer: perTenant(&fakeIssuer{issued: issued, err: tc.issueErr}),
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			j, err := s.Enqueue(auth.WithActor(ctx, "alice"), domain.DefaultTenant, id, domain.JobCertIssue)
			if err != nil {
				t.Fatal(err)
			}
			if !woken || j.RequestedBy != "alice" || j.State != domain.JobQueued {
				t.Fatalf("woken %v job %+v", woken, j)
			}
			go jobs.NewWorker(st, s.JobHandlers(time.Hour)).Run(ctx)
			deadline := time.Now().Add(5 * time.Second)
			for {
				got, err := st.GetJob(t.Context(), j.ID)
				if err != nil {
					t.Fatal(err)
				}
				if got.Attempts == 1 && got.State == tc.want {
					req, err := st.GetCertificate(t.Context(), id)
					if err != nil {
						t.Fatal(err)
					}
					if tc.issueErr != nil && (got.LastError != "acme down" || got.RunAt.UnixMilli() != req.RenewalNextAttemptAt.UnixMilli()) {
						t.Fatalf("job %+v, request retries at %v", got, req.RenewalNextAttemptAt)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("job %+v", got)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// Policy may have changed since the job was requested. Waiting does not help, so it is not retried.
func TestService_job_checksPolicy(t *testing.T) {
	now := time.Now().UTC()
	st, id, issued := lockingFixture(t, now)
	cert, err := st.GetCertificate(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	profile := &domain.Profile{Name: "p", NamePatterns: []string{"other.test"}}
	if err := st.CreateProfile(t.Context(), profile); err != nil {
		t.Fatal(err)
	}
	cert.ProfileID = &profile.ID
	if err := st.UpdateCertificate(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&fakeIssuer{issued: issued})}
	for _, kind := range []domain.JobKind{domain.JobCertIssue, domain.JobCertRenew} {
		err := s.JobHandlers(time.Hour)[kind](t.Context(), &domain.Job{TenantID: domain.DefaultTenant, Kind: kind, SubjectID: id})
		if want := jobs.Permanent(err); err == nil || reflect.TypeOf(err) != reflect.TypeOf(want) {
			t.Errorf("%s: got %v", kind, err)
		}
	}
	got, err := st.GetCertificate(t.Context(), id)
	if err != nil || got.Status != domain.StatusFailed || got.RenewalStartedAt != nil {
		t.Errorf("got %+v %v", got, err)
	}
}

func TestService_Enqueue_rejects(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	s := &Service{Store: st, Clock: fixedClock{t: now}}
	if _, err := s.Enqueue(t.Context(), domain.DefaultTenant, uuid.New(), domain.JobCertIssue); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown certificate: %v", err)
	}
	manual := &domain.Certificate{Name: "m", ProviderKind: domain.ProviderKindManual, Domains: []string{"m.test"}, Status: domain.StatusDraft}
	if err := st.CreateCertificate(t.Context(), manual); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enqueue(t.Context(), domain.DefaultTenant, manual.ID, domain.JobCertIssue); !errors.Is(err, ErrNotACME) {
		t.Errorf("manual certificate: %v", err)
	}
	if _, err := s.Enqueue(t.Context(), domain.DefaultTenant, id, domain.JobCertIssue); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimJob(t.Context(), port.JobClaim{LockedBy: "w", Now: now.Add(time.Second), Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enqueue(t.Context(), domain.DefaultTenant, id, domain.JobCertRenew); !errors.Is(err, ErrInProgress) {
		t.Errorf("running job: %v", err)
	}
}

// After a crash the job can be taken over a little before the certificate's own lock expires.
func TestService_jobWaitsForCertificateLock(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	if ok, err := st.ClaimRenewal(t.Context(), id, now, now.Add(-time.Hour)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&fakeIssuer{})}
	err := s.JobHandlers(time.Hour)[domain.JobCertIssue](t.Context(), &domain.Job{TenantID: domain.DefaultTenant, SubjectID: id})
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("got %v", err)
	}
}

// If a worker dies, or loses the job, after storing the certificate, the next run must not order
// another one.
func TestService_jobRunTwice_ordersOnce(t *testing.T) {
	now := time.Now().UTC()
	for _, kind := range []domain.JobKind{domain.JobCertIssue, domain.JobCertRenew} {
		st, id, issued := lockingFixture(t, now)
		orders := 0
		s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&hookIssuer{
			fakeIssuer: fakeIssuer{issued: issued}, hook: func(context.Context) { orders++ },
		})}
		run := func() {
			t.Helper()
			j, err := s.Enqueue(t.Context(), domain.DefaultTenant, id, kind)
			if err != nil {
				t.Fatal(err)
			}
			h := s.JobHandlers(time.Hour)[kind]
			for range 2 {
				if err := h(t.Context(), j); err != nil {
					t.Fatal(err)
				}
				// As a crash would leave it.
				held := now.Add(-time.Hour)
				if ok, err := st.ClaimRenewal(t.Context(), id, held, held); err != nil || !ok {
					t.Fatal(ok, err)
				}
				if err := st.StartRenewal(t.Context(), id, held, 1, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := h(t.Context(), j); err != nil {
				t.Fatal(err)
			}
		}
		run()
		if orders != 1 {
			t.Fatalf("%s: %d orders for one job", kind, orders)
		}
		req, err := st.GetCertificate(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if req.Status != domain.StatusIssued || req.RenewalStartedAt != nil {
			t.Fatalf("%s: status %q lock %v", kind, req.Status, req.RenewalStartedAt)
		}
		run() // a new request does order again
		if orders != 2 {
			t.Fatalf("%s: %d orders for two requests", kind, orders)
		}
	}
}

func TestService_panicCountsAsFailure(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	s := &Service{Store: st, Clock: fixedClock{t: now}, Issuer: perTenant(&hookIssuer{hook: func(context.Context) { panic("boom") }})}
	if err := s.IssueACME(t.Context(), domain.DefaultTenant, id); err == nil {
		t.Fatal("expected an error")
	}
	req, err := st.GetCertificate(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if req.RenewalFailures != 1 || req.RenewalNextAttemptAt == nil || req.Status != domain.StatusFailed || req.RenewalStartedAt != nil {
		t.Fatalf("got %+v", req)
	}
}

func TestService_jobError_ignoresPastRetryTime(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	past := now.Add(-time.Hour)
	if ok, err := st.ClaimRenewal(t.Context(), id, now, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := st.FinishRenewal(t.Context(), id, now, "", 1, &past); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Clock: fixedClock{t: now}}
	// A set retry time would come back as a wrapped error.
	if got := s.jobError(t.Context(), &domain.Job{TenantID: domain.DefaultTenant, SubjectID: id}, errors.New("boom")); errors.Unwrap(got) != nil {
		t.Fatalf("expected the default backoff, got %#v", got)
	}
}
