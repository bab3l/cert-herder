package acmesvc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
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
				Repo: st, Jobs: st, Clock: fixedClock{t: now}, Wake: func() { woken = true },
				Issuer: &fakeIssuer{issued: issued, err: tc.issueErr},
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			j, err := s.Enqueue(auth.WithActor(ctx, "alice"), id, domain.JobCertIssue)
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
					req, err := st.GetCertRequest(t.Context(), id)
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

func TestService_Enqueue_rejects(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	s := &Service{Repo: st, Jobs: st, Clock: fixedClock{t: now}}
	if _, err := s.Enqueue(t.Context(), uuid.New(), domain.JobCertIssue); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown request: %v", err)
	}
	manual := &domain.CertRequest{Name: "m", ProviderKind: domain.ProviderKindManual, Domains: []string{"m.test"}, Status: domain.StatusDraft}
	if err := st.CreateCertRequest(t.Context(), manual); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enqueue(t.Context(), manual.ID, domain.JobCertIssue); !errors.Is(err, ErrNotACME) {
		t.Errorf("manual request: %v", err)
	}
	if _, err := s.Enqueue(t.Context(), id, domain.JobCertIssue); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimJob(t.Context(), "w", now.Add(time.Second), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enqueue(t.Context(), id, domain.JobCertRenew); !errors.Is(err, ErrInProgress) {
		t.Errorf("running job: %v", err)
	}
}

// After a crash the job is taken over long before the request's own lock expires.
func TestService_jobWaitsForRequestLock(t *testing.T) {
	now := time.Now().UTC()
	st, id, _ := lockingFixture(t, now)
	if ok, err := st.ClaimRenewal(t.Context(), id, now, now.Add(-time.Hour)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s := &Service{Repo: st, Jobs: st, Clock: fixedClock{t: now}, Issuer: &fakeIssuer{}}
	err := s.JobHandlers(time.Hour)[domain.JobCertIssue](t.Context(), &domain.Job{SubjectID: id})
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("got %v", err)
	}
}
