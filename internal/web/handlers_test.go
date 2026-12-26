package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func webTestStore(t *testing.T) *sqlstore.Store {
	t.Helper()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := sqlstore.Open("sqlite", "file:"+name+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	return sqlstore.New(db, "sqlite")
}

func asAdmin(r *http.Request) *http.Request {
	return r.WithContext(auth.WithPrincipal(r.Context(), domain.Principal{TenantID: domain.DefaultTenant, Role: domain.RoleAdmin, Actor: "alice"}))
}

func TestWeb_Index(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	rec := httptest.NewRecorder()
	h.Index(rec, asAdmin(httptest.NewRequest(http.MethodGet, "/", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<h1>Certificates</h1>") {
		t.Fatal("missing title")
	}
}

func TestWeb_CreateCertificate_redirect(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=t&domains=z.test&provider_kind=manual"
	req := asAdmin(httptest.NewRequest(http.MethodPost, "/web/certificates", strings.NewReader(form)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertificate(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	list, err := st.Tenant(domain.DefaultTenant).ListCertificates(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
}

func TestWeb_CreateCertificate_HTMX(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=h&domains=h.test&provider_kind=manual"
	req := asAdmin(httptest.NewRequest(http.MethodPost, "/web/certificates", strings.NewReader(form)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	h.CreateCertificate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<tr>") {
		t.Fatal("expected table row fragment")
	}
}

func TestWeb_CreateCertificate_validation(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	req := asAdmin(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("name=&domains=")))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertificate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestWeb_CreateCertificate_badProvider(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=x&domains=y.z&provider_kind=invalid"
	req := asAdmin(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertificate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestWeb_CreateAPIKey_badExpiry(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	for expires, want := range map[string]int{"9999-12-31T23:59:59-01:00": http.StatusBadRequest, "9999-12-31": http.StatusOK} {
		form := url.Values{"name": {"k"}, "role": {"viewer"}, "expires_at": {expires}}
		req := httptest.NewRequest(http.MethodPost, "/web/api-keys", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.CreateAPIKey(rec, asAdmin(req))
		if rec.Code != want {
			t.Errorf("%s: status %d, want %d: %s", expires, rec.Code, want, rec.Body)
		}
	}
}

func TestWeb_needsPrincipal(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Stores: st, Audit: &audit.Logger{Repo: st}}
	for _, f := range []http.HandlerFunc{h.Index, h.CreateCertificate, h.ListAPIKeys, h.CreateAPIKey, h.RevokeAPIKey} {
		rec := httptest.NewRecorder()
		f(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("code %d", rec.Code)
		}
	}
}
