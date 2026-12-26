package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestValidateCredentials_LDAPDialFailure(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:             "ldap",
		LDAPHost:         "127.0.0.1",
		LDAPPort:         389,
		LDAPBindDN:       "cn=x",
		LDAPBindPassword: "y",
		LDAPBaseDN:       "dc=test",
		LDAPUserFilter:   "(uid=%s)",
	}
	err := ValidateCredentials(t.Context(), cfg, "u", "p", nil, WithLDAPDialer(errLDAPDialer{}))
	if err == nil || !errors.Is(err, ErrLDAPDown) {
		t.Fatalf("got %v", err)
	}
}

type errLDAPDialer struct{}

func (errLDAPDialer) DialURL(string) (LDAPConnection, error) {
	return nil, errors.New("ldap unavailable")
}

func TestValidateCredentials_LDAP_EmptyUser(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:             "ldap",
		LDAPHost:         "127.0.0.1",
		LDAPPort:         65530,
		LDAPBindDN:       "cn=x",
		LDAPBindPassword: "y",
		LDAPBaseDN:       "dc=test",
		LDAPUserFilter:   "(uid=%s)",
	}
	err := ValidateCredentials(t.Context(), cfg, "", "p", nil)
	if err == nil || !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("got %v", err)
	}
}

func TestMiddleware_Disabled(t *testing.T) {
	mw := WebSessionMiddleware(config.AuthConfig{Mode: "disabled"}, nil)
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

func TestValidateCredentials_Basic_OK(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("goodpass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "u.txt")
	if err := os.WriteFile(p, []byte("u:"+string(hash)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: p}
	if err := ValidateCredentials(t.Context(), cfg, "u", "goodpass", nil); err != nil {
		t.Fatal(err)
	}
}

func TestValidateCredentials_Basic_BadPassword(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	p := filepath.Join(t.TempDir(), "u2.txt")
	_ = os.WriteFile(p, []byte("u:"+string(hash)+"\n"), 0o600)

	var auditCalls int
	audit := &stubAudit{fn: func() { auditCalls++ }}
	err := ValidateCredentials(t.Context(), config.AuthConfig{Mode: "basic", BasicUsersFile: p}, "u", "wrong", audit)
	if err == nil || !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("got %v", err)
	}
	if auditCalls < 1 {
		t.Fatal("expected audit on failure")
	}
}

func TestValidateCredentials_Basic_MissingUsersFile(t *testing.T) {
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: "/nonexistent/cert-herder-users.txt"}
	err := ValidateCredentials(t.Context(), cfg, "u", "p", nil)
	if err == nil || !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestValidateCredentials_Basic_UserLoaderError(t *testing.T) {
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: "ignored"}
	err := ValidateCredentials(t.Context(), cfg, "u", "p", nil, WithBasicUserLoader(func(string) (map[string]string, error) {
		return nil, errors.New("boom")
	}))
	if err == nil || !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestValidateCredentials_Basic_WithBasicUsers(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.AuthConfig{Mode: "basic", BasicUsersFile: ""}
	if err := ValidateCredentials(t.Context(), cfg, "alice", "pw", nil, WithBasicUsers(map[string]string{"alice": string(hash)})); err != nil {
		t.Fatal(err)
	}
}

func TestWebSessionMiddleware_RedirectWithoutSession(t *testing.T) {
	cfg := config.Config{PublicURL: "http://127.0.0.1:8080", Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "/x"}}
	sm := NewSessionManager(cfg)
	mw := WebSessionMiddleware(cfg.Auth, sm)
	inner := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("next must not run") }))
	h := sm.LoadAndSave(inner)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/secret?x=1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/web/login?next=") {
		t.Fatalf("location %q", loc)
	}
}

func TestWebSessionMiddleware_WithSessionUser(t *testing.T) {
	cfg := config.Config{PublicURL: "http://127.0.0.1:8080", Auth: config.AuthConfig{Mode: "basic", BasicUsersFile: "/x"}}
	sm := NewSessionManager(cfg)
	var actor string
	inner := WebSessionMiddleware(cfg.Auth, sm)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor = Actor(r.Context())
	}))
	h := sm.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), SessionUserKey, "bob")
		inner.ServeHTTP(w, r)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if actor != "bob" {
		t.Fatalf("actor %q", actor)
	}
}

type stubAudit struct {
	fn func()
}

func (s *stubAudit) Append(_ context.Context, _ domain.TenantID, _ *domain.AuditEvent) error {
	if s.fn != nil {
		s.fn()
	}
	return nil
}

func (s *stubAudit) ListRecent(context.Context, domain.TenantID, int) ([]domain.AuditEvent, error) {
	return nil, nil
}
