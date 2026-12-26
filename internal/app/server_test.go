package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/httpchallenge"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func testAppDeps(t *testing.T) (config.Config, *sqlstore.Store, func()) {
	t.Helper()
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_AUTH_MODE", "disabled")
	t.Cleanup(func() { t.Setenv("CERT_HERDER_AUTH_MODE", "") })
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := sqlstore.Open("sqlite", "file:"+name+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	cleanup := func() { _ = db.Close() }
	return cfg, st, cleanup
}

func TestNewHandler_health(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), httpchallenge.NewMemoryStore(), &audit.Logger{Repo: st}, nil, renewal.NewPolicy(cfg.ACME))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestNewHandler_acmeChallenge(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	tokens := httpchallenge.NewMemoryStore()
	_ = tokens.Put(t.Context(), "tok123", "keyauth-value")
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), tokens, &audit.Logger{Repo: st}, nil, renewal.NewPolicy(cfg.ACME))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/.well-known/acme-challenge/tok123")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	b, _ := io.ReadAll(res.Body)
	if string(b) != "keyauth-value" {
		t.Fatalf("body %q", b)
	}
	res2, err := http.Get(srv.URL + "/.well-known/acme-challenge/missing")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res2.StatusCode)
	}
}

func TestNewHandler_apiRequiresKey(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), httpchallenge.NewMemoryStore(), &audit.Logger{Repo: st}, nil, renewal.NewPolicy(cfg.ACME))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/api/v1/cert-requests")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestNewHandler_apiWithValidKey(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	plain, _, err := st.CreateAPIKey(t.Context(), "test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), httpchallenge.NewMemoryStore(), &audit.Logger{Repo: st}, nil, renewal.NewPolicy(cfg.ACME))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/cert-requests", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", plain)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestNewHandler_metrics(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	req := &domain.CertRequest{
		Name:         "m",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"metrics.test"},
		Status:       domain.StatusDraft,
	}
	if err := st.CreateCertRequest(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), httpchallenge.NewMemoryStore(), &audit.Logger{Repo: st}, nil, renewal.NewPolicy(cfg.ACME))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	res, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if !strings.Contains(body, "cert_herder_cert_requests") {
		t.Fatalf("metrics body missing gauge name: %s", body)
	}
	if !strings.Contains(body, "cert_herder_acme_in_renewal_window") {
		t.Fatalf("metrics body missing renewal window gauge: %s", body)
	}
}

func TestNewHandler_loginRequiredAndLimited(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth.Mode = "basic"
	h := NewHandler(cfg, st, manual.NewSQLBacked(st), httpchallenge.NewMemoryStore(), &audit.Logger{Repo: st}, nil,
		renewal.NewPolicy(cfg.ACME), auth.WithBasicUsers(map[string]string{"alice": string(hash)}))
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do(http.MethodPost, "/web/api-keys", "name=x&expires_at=2099-01-01"); !strings.HasPrefix(w.Header().Get("Location"), "/web/login") {
		t.Fatalf("API key page open without login: %d", w.Code)
	}
	if w := do(http.MethodPost, "/web/login", "username=alice&password=right"); w.Code != http.StatusSeeOther {
		t.Fatalf("valid login: %d", w.Code)
	}
	for range 10 {
		if w := do(http.MethodPost, "/web/login", "username=alice&password=wrong"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", w.Code)
		}
	}
	if w := do(http.MethodPost, "/web/login", "username=alice&password=right"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("after 10 failures: %d", w.Code)
	}
}
