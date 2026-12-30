package sqlstore

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"

	"github.com/bab3l/cert-herder/internal/apiauth"
	"github.com/bab3l/cert-herder/internal/audit"
	"github.com/bab3l/cert-herder/internal/domain"
)

func TestRefusedKeys(t *testing.T) {
	db, err := Open(dialectSQLite, "file:"+filepath.Join(t.TempDir(), "refused.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	checkRefusedKeys(t, db, dialectSQLite)
}

// checkRefusedKeys sends many requests with wrong API keys to an empty database.
func checkRefusedKeys(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stored := func() (rows, longest int) {
		t.Helper()
		must(db.QueryRow("SELECT COUNT(*), COALESCE(MAX(LENGTH(resource_id)), 0) FROM audit_events").Scan(&rows, &longest))
		return rows, longest
	}

	// An earlier version stored one entry for each request, with the whole path.
	must(migrateTo(ctx, db, dialect, 11))
	const old = 300
	for i := range old {
		_, err := db.Exec(db.Rebind(`INSERT INTO audit_events (tenant_id, id, actor, action, resource_type, resource_id, created_at)
			VALUES ('default', ?, 'unknown', 'credential.auth_failure', 'http', ?, ?)`),
			fmt.Sprintf("00000000-0000-4000-8000-%012d", i), "/api/v1/"+strings.Repeat("é", 5000), formatTime(time.Now().Add(-2*time.Hour+time.Duration(i)*time.Millisecond)))
		must(err)
	}
	must(Migrate(ctx, db, dialect))
	if rows, longest := stored(); rows != old || longest > 200 {
		t.Errorf("after the upgrade: %d entries, the longest has %d characters", rows, longest)
	}

	s := newTestStore(db, dialect)
	must(s.Append(ctx, domain.DefaultTenant, &domain.AuditEvent{Actor: "mallory", Action: domain.AuditKeyRead, CreatedAt: time.Now().Add(-time.Hour)}))
	key, err := s.CreateCredential(ctx, adminCredential("terraform", time.Hour))
	must(err)
	public, _, _ := strings.Cut(key, ".")
	log := &audit.Logger{Repo: s.Store}
	h := apiauth.Middleware(s.Store, log)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	send := func(addr, key, path string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path, r.RemoteAddr = path, addr
		r.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	before, _ := stored()
	const one = "192.0.2.1:1000"
	const total = 10000
	for i := range total {
		addr, wrong := one, "x"
		if i%2 == 1 {
			addr = fmt.Sprintf("[2001:db8:%x:%x::1]:1000", i>>8, i&255)
		}
		switch i % 100 {
		case 0:
			wrong = public + ".wrong"
		case 1:
			wrong = "ch_\xff.x" // not UTF-8, which PostgreSQL refuses
		}
		if code := send(addr, wrong, "/api/v1/\x00\xff"+strings.Repeat("a", 900)); code != http.StatusUnauthorized {
			t.Fatalf("a wrong key: %d", code)
		}
		if i%1000 == 0 {
			if code := send(one, key, "/api/v1/certificates"); code != http.StatusTeapot {
				t.Fatalf("a valid key during the flood: %d", code)
			}
		}
	}
	send(one, "x", "/api/v1/"+strings.Repeat("a", 900_000))
	log.Flush()
	rows, longest := stored()
	if n := rows - before; n < 2 || n > 20 || longest > 210 {
		t.Errorf("%d requests added %d entries; the longest path has %d characters", total, n, longest)
	}

	events, err := s.ListRecent(ctx, domain.DefaultTenant, 200)
	must(err)
	var refused, others int
	var summary domain.AuditEvent
	for _, e := range events {
		switch {
		case e.Action != domain.AuditCredentialAuthFail:
			others++
		case e.Details["refused_in_total"] != "":
			summary = e
			fallthrough
		default:
			refused++
		}
	}
	if others != 1 || refused > 50 {
		t.Errorf("the newest entries: %d refusals and %d others", refused, others)
	}
	if d := summary.Details; d["refused_in_total"] != fmt.Sprint(total+1) || d["addresses"] != "more than 1000" || !strings.HasPrefix(d["most_from"], `"192.0.2.1" (at least `) {
		t.Errorf("summary %+v", summary)
	}
	if dialect == dialectSQLite { // or the audit page is slow with very many refusals
		var id, parent, unused int
		var plan string
		must(db.QueryRow(`EXPLAIN QUERY PLAN SELECT * FROM audit_events WHERE tenant_id = ?
			AND action NOT IN ('credential.auth_failure', 'auth.login_failure') ORDER BY created_at DESC LIMIT ?`, "default", 200).Scan(&id, &parent, &unused, &plan))
		if !strings.Contains(plan, "idx_audit_events_others") {
			t.Errorf("the audit page reads all refusals: %s", plan)
		}
	}
	if _, ok := s.HTTP01Answer(ctx, "\xff\x00"); ok {
		t.Error("answered a challenge")
	}
	if der, err := s.GetCRL(ctx, "\xff\x00"); der != nil || err != nil {
		t.Errorf("CRL: %v", err)
	}
}
