package sqlstore

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestStore_idempotentRequests(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+t.Name()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkIdempotentRequests(t, db, dialectSQLite)
}

// checkIdempotentRequests runs against every supported database, starting from an empty one. The credential is from
// before the upgrade that added the table.
func checkIdempotentRequests(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(migrateTo(ctx, db, dialect, 10))
	s := newTestStore(db, dialect)
	credential := adminCredential("old", time.Hour)
	key, err := s.CreateCredential(ctx, credential)
	must(err)
	must(Migrate(ctx, db, dialect))
	if p, err := s.ValidateCredential(ctx, key); err != nil || p.CredentialID != credential.ID {
		t.Fatalf("after the upgrade: %+v, %v", p, err)
	}

	now := time.Now()
	request := domain.IdempotentRequest{CredentialID: credential.ID, Key: "k", Digest: []byte("one"), APIKey: "first"}
	refused := func(r domain.IdempotentRequest, at time.Time, want error) {
		t.Helper()
		if c, err := s.ClaimRequest(ctx, r, at); !errors.Is(err, want) {
			t.Fatalf("got %+v, %v, want %v", c, err, want)
		}
	}
	// race returns what one of many simultaneous attempts got, all others being refused.
	race := func(at time.Time) *domain.RequestClaim {
		t.Helper()
		var mu sync.Mutex
		var wg sync.WaitGroup
		var won []*domain.RequestClaim
		for range 10 {
			wg.Go(func() {
				c, err := s.ClaimRequest(ctx, request, at)
				if err != nil && !errors.Is(err, port.ErrRequestRunning) {
					t.Error(err)
				}
				if err == nil {
					mu.Lock()
					defer mu.Unlock()
					won = append(won, c)
				}
			})
		}
		wg.Wait()
		if len(won) != 1 {
			t.Fatalf("%d attempts may work on the request at once", len(won))
		}
		return won[0]
	}

	first := race(now)
	if first.Resumed || first.Answer != nil || first.ObjectID == uuid.Nil {
		t.Fatalf("%+v", first)
	}
	other := request
	other.Digest = []byte("two")
	refused(other, now, port.ErrOtherRequest)

	// The first attempt crashed.
	refused(request, now.Add(domain.RequestLease-time.Second), port.ErrRequestRunning)
	later := now.Add(domain.RequestLease + time.Second)
	request.APIKey = "second"
	second := race(later)
	if !second.Resumed || second.ObjectID != first.ObjectID || second.APIKey != "first" || second.Holder == first.Holder {
		t.Fatalf("resumed as %+v, first %+v", second, first)
	}
	// Or it was only slow.
	if err := s.AnswerRequest(ctx, first, domain.StoredAnswer{Status: 1}); !errors.Is(err, port.ErrNotFound) {
		t.Fatalf("the former holder's answer: %v", err)
	}
	must(s.ForgetRequest(ctx, first))
	must(s.ReleaseRequest(ctx, first))
	refused(request, later, port.ErrRequestRunning)

	object := uuid.New()
	first.ObjectID, second.ObjectID = uuid.New(), object
	if err := s.SetRequestObject(ctx, first); !errors.Is(err, port.ErrNotFound) {
		t.Fatalf("the former holder's object: %v", err)
	}
	must(s.SetRequestObject(ctx, second))
	must(s.ReleaseRequest(ctx, second))
	third := race(later)
	if third.ObjectID != object || third.APIKey != "first" {
		t.Fatalf("%+v", third)
	}
	must(s.AnswerRequest(ctx, third, domain.StoredAnswer{Status: 201, Header: map[string][]string{"A": {"b"}}, Body: []byte("body")}))
	must(s.ForgetRequest(ctx, third)) // too late
	refused(other, later, port.ErrOtherRequest)
	replay, err := s.ClaimRequest(ctx, request, now.Add(domain.RequestKept-time.Second))
	must(err)
	if a := replay.Answer; a == nil || a.Status != 201 || string(a.Body) != "body" || a.Header["A"][0] != "b" {
		t.Fatalf("answer %+v", a)
	}

	// The key means something else for others.
	colleague := adminCredential("colleague", time.Hour)
	_, err = s.CreateCredential(ctx, colleague)
	must(err)
	theirs := request
	theirs.CredentialID = colleague.ID
	c, err := s.ClaimRequest(ctx, theirs, later)
	must(err)
	if c.Resumed || c.Answer != nil || c.ObjectID == first.ObjectID {
		t.Fatalf("another credential got %+v", c)
	}
	must(s.ForgetRequest(ctx, c))
	if c, err = s.ClaimRequest(ctx, theirs, later); err != nil || c.Resumed {
		t.Fatalf("after a failure that changed nothing: %+v, %v", c, err)
	}
	tenant := &domain.Tenant{Name: "other"}
	must(s.CreateTenant(ctx, tenant))
	if _, err := s.Store.Tenant(tenant.ID).ClaimRequest(ctx, request, later); !errors.Is(err, port.ErrBadReference) {
		t.Fatalf("a credential of another tenant: %v", err)
	}

	// What one credential can store is limited, but it still gets the answers it has.
	greedy := adminCredential("greedy", time.Hour)
	_, err = s.CreateCredential(ctx, greedy)
	must(err)
	big := domain.IdempotentRequest{CredentialID: greedy.ID, Key: "big", Digest: []byte("big")}
	c, err = s.ClaimRequest(ctx, big, now)
	must(err)
	must(s.AnswerRequest(ctx, c, domain.StoredAnswer{Status: 200, Body: make([]byte, domain.RequestsKept*3/4)})) // more in Base64
	for _, key := range []string{"new", "new"} {
		var invalid domain.InvalidError
		if c, err := s.ClaimRequest(ctx, domain.IdempotentRequest{CredentialID: greedy.ID, Key: key, Digest: []byte("new")}, now); !errors.As(err, &invalid) {
			t.Fatalf("beyond the limit: %+v, %v", c, err)
		}
	}
	if c, err := s.ClaimRequest(ctx, big, now); err != nil || c.Answer == nil {
		t.Fatalf("the big answer: %v", err)
	}
	must(s.DeleteCredential(ctx, greedy.ID))
	c, err = s.ClaimRequest(ctx, theirs, later)
	if !errors.Is(err, port.ErrRequestRunning) {
		t.Fatalf("others are not affected: %+v, %v", c, err)
	}

	count := func() (n int) {
		t.Helper()
		must(db.Get(&n, "SELECT COUNT(*) FROM idempotent_requests"))
		return n
	}
	// Expired keys can be used again, and are deleted.
	expired := now.Add(domain.RequestKept + time.Second)
	again, err := s.ClaimRequest(ctx, other, expired)
	must(err)
	if again.Resumed || again.Answer != nil || again.ObjectID == first.ObjectID {
		t.Fatalf("after a day: %+v", again)
	}
	if n, err := s.DeleteExpiredRequests(ctx, expired.Add(domain.RequestKept)); err != nil || n == 0 || count() != 0 {
		t.Fatalf("deleted %d, %v, left %d", n, err, count())
	}
	_, err = s.ClaimRequest(ctx, request, now)
	must(err)
	must(s.DeleteCredential(ctx, credential.ID))
	if count() != 0 {
		t.Fatal("the requests of a deleted credential are still there")
	}
}
