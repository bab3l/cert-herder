package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestLDAPMiddleware_DialFailure(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:             "ldap",
		LDAPHost:         "127.0.0.1",
		LDAPPort:         389,
		LDAPBindDN:       "cn=x",
		LDAPBindPassword: "y",
		LDAPBaseDN:       "dc=test",
		LDAPUserFilter:   "(uid=%s)",
	}
	mw := Middleware(cfg, nil, WithLDAPDialer(errLDAPDialer{}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("u", "p")
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next must not run") })).
		ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
}

type errLDAPDialer struct{}

func (errLDAPDialer) DialURL(string) (LDAPConnection, error) {
	return nil, errors.New("ldap unavailable")
}

func TestLDAPMiddleware_NoCredentials(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:             "ldap",
		LDAPHost:         "127.0.0.1",
		LDAPPort:         65530,
		LDAPBindDN:       "cn=x",
		LDAPBindPassword: "y",
		LDAPBaseDN:       "dc=test",
		LDAPUserFilter:   "(uid=%s)",
	}
	mw := Middleware(cfg, nil)
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next must not run") })).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestMiddleware_Disabled(t *testing.T) {
	mw := Middleware(config.AuthConfig{Mode: "disabled"}, nil)
	var saw string
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saw = Actor(r.Context())
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if saw != "anonymous" {
		t.Fatal(saw)
	}
}

func TestLoadBcryptUsers_Errors(t *testing.T) {
	if _, err := LoadBcryptUsers(""); err == nil {
		t.Fatal("empty path")
	}
	if _, err := LoadBcryptUsers("/nonexistent/path/that/does/not/exist"); err == nil {
		t.Fatal("missing file")
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("nocolon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBcryptUsers(bad); err == nil {
		t.Fatal("invalid line")
	}
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# only comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBcryptUsers(empty); err == nil {
		t.Fatal("no users")
	}
}

func TestLoadBcryptUsers_OK(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "users.txt")
	if err := os.WriteFile(p, []byte("alice:"+string(hash)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadBcryptUsers(p)
	if err != nil || m["alice"] != string(hash) {
		t.Fatalf("%v %v", err, m)
	}
}

func TestBasicMiddleware_AcceptsValidPassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("goodpass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "u.txt")
	if err := os.WriteFile(p, []byte("u:"+string(hash)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: p}
	mw := Middleware(cfg, nil)
	var actor string
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor = Actor(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("u", "goodpass")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if actor != "u" {
		t.Fatal(actor)
	}
}

func TestBasicMiddleware_RejectBadPassword(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	p := filepath.Join(t.TempDir(), "u2.txt")
	_ = os.WriteFile(p, []byte("u:"+string(hash)+"\n"), 0o600)

	var auditCalls int
	audit := &stubAudit{fn: func() { auditCalls++ }}
	mw := Middleware(config.AuthConfig{Mode: "basic", BasicUsersFile: p}, audit)
	h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("should not reach") }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("u", "wrong")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", rec.Code)
	}
	if auditCalls < 1 {
		t.Fatal("expected audit on failure")
	}
}

func TestBasicMiddleware_MissingUsersFileReturns503(t *testing.T) {
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: "/nonexistent/cert-herder-users.txt"}
	mw := Middleware(cfg, nil)
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next must not run") })).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestBasicMiddleware_UserLoaderErrorReturns503(t *testing.T) {
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: "ignored"}
	mw := Middleware(cfg, nil, WithBasicUserLoader(func(string) (map[string]string, error) {
		return nil, errors.New("boom")
	}))
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next must not run") })).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestBasicMiddleware_WithBasicUsers(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: ""}
	mw := Middleware(cfg, nil, WithBasicUsers(map[string]string{"alice": string(hash)}))
	var actor string
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor = Actor(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("alice", "pw")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if actor != "alice" {
		t.Fatal(actor)
	}
}

type stubAudit struct {
	fn func()
}

func (s *stubAudit) Append(_ context.Context, _ *domain.AuditEvent) error {
	if s.fn != nil {
		s.fn()
	}
	return nil
}

func (s *stubAudit) ListRecent(context.Context, int) ([]domain.AuditEvent, error) {
	return nil, nil
}
