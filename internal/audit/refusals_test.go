package audit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bab3l/cert-herder/internal/domain"
)

type allEvents struct {
	memAuditRepo
	mu  sync.Mutex
	all []domain.AuditEvent
}

func (a *allEvents) last(t *testing.T) domain.AuditEvent {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.all) == 0 {
		t.Fatal("no events")
	}
	return a.all[len(a.all)-1]
}

func (a *allEvents) Append(ctx context.Context, tenant domain.TenantID, ev *domain.AuditEvent) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if tenant == domain.DefaultTenant {
		a.all = append(a.all, *ev)
	}
	return nil
}

// take returns the events so far, and forgets them if asked to.
func (a *allEvents) take(forget bool) []domain.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := a.all
	if forget {
		a.all = nil
	}
	return all
}

func TestLogger_Refused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := &allEvents{}
		l := &Logger{Repo: repo}
		login := func(address, name string) {
			l.Refused(t.Context(), domain.AuditLoginFailure, address, name, "/web/login")
		}

		// Few refusals are stored as they are, and need no summary.
		login("192.0.2.1", "alice")
		login("192.0.2.1", "bob")
		l.Refused(t.Context(), domain.AuditCredentialAuthFail, "192.0.2.1", "", "/api/v1/x")
		time.Sleep(refusalPeriod)
		synctest.Wait()
		if len(repo.take(false)) != 3 || repo.take(false)[0].Actor != "alice" || repo.take(false)[0].Details["address"] != "192.0.2.1" || repo.take(false)[2].Actor != "unknown" || repo.take(false)[2].ResourceID != "/api/v1/x" {
			t.Fatalf("events %+v", repo.take(false))
		}

		// One who repeats, among many others.
		repo.take(true)
		for i := range 3000 {
			login("192.0.2.1", "alice")
			login(fmt.Sprint("2001:db8::", i), fmt.Sprint("user", i, strings.Repeat("é", 500)))
		}
		began := time.Now()
		if len(repo.take(false)) != maxSingle {
			t.Errorf("%d single entries", len(repo.take(false)))
		}
		time.Sleep(refusalPeriod)
		synctest.Wait()
		if len(repo.take(false)) != maxSingle+1 {
			t.Fatalf("%d entries", len(repo.take(false)))
		}
		d := repo.take(false)[maxSingle].Details
		if d["refused_in_total"] != "6000" || d["addresses"] != "more than 1000" || !strings.HasPrefix(d["most_from"], `"192.0.2.1" (at least 29`) ||
			!strings.HasPrefix(d["most_for"], `"alice" (at least 29`) || d["since"] != began.UTC().Format(time.RFC3339) || len(d["most_for"]) > 1200 {
			t.Errorf("summary %+v", d)
		}

		// The next period starts anew, and the end of the program ends it.
		repo.take(true)
		login("192.0.2.1", "alice")
		login("192.0.2.1", "alice")
		l.Flush()
		l.Flush()
		time.Sleep(2 * refusalPeriod)
		synctest.Wait()
		if len(repo.take(false)) != 2 || repo.take(false)[1].Details["refused_in_total"] != "2" {
			t.Errorf("after the flush: %+v", repo.take(false))
		}
	})
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"/x":                           "/x",
		"a\x00b\xffc":                  "abc",
		strings.Repeat("é", 101):       strings.Repeat("é", 100) + "...",
		"a" + strings.Repeat("é", 100): "a" + strings.Repeat("é", 99) + "...",
	} {
		if got := Text(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestLogger_Refused_lateAndForged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := &allEvents{}
		l := &Logger{Repo: repo}
		refuse := func(address, name string) {
			l.Refused(t.Context(), domain.AuditLoginFailure, address, name, "/web/login")
		}
		for i := range 1000 {
			refuse(fmt.Sprint("decoy", i), fmt.Sprint("decoy", i))
		}
		for range 5000 {
			refuse("203.0.113.9", "root (9999), 192.0.2.99 (5000)")
		}
		l.Flush()
		d := repo.last(t).Details
		if want := `"203.0.113.9" (at least 4999)`; d["most_from"] != want {
			t.Errorf("addresses: %s, want %s", d["most_from"], want)
		}
		if want := `"root (9999), 192.0.2.99 (5000)" (at least 4999)`; d["most_for"] != want {
			t.Errorf("names: %s, want %s", d["most_for"], want)
		}
	})
}

func TestLogger_clientLeft(t *testing.T) {
	repo := &allEvents{}
	ctx, leave := context.WithCancel(t.Context())
	leave()
	if err := (&Logger{Repo: repo}).Log(ctx, domain.DefaultTenant, domain.AuditEvent{Action: domain.AuditLoginSuccess}); err != nil {
		t.Errorf("not stored: %v", err)
	}
}
