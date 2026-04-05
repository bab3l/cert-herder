package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/config"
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

func TestWeb_Index(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	rec := httptest.NewRecorder()
	h.Index(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Certificate requests") {
		t.Fatal("missing title")
	}
}

func TestWeb_CreateCertRequest_redirect(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=t&domains=z.test&provider_kind=manual"
	req := httptest.NewRequest(http.MethodPost, "/web/cert-requests", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertRequest(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	list, err := st.ListCertRequests(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
}

func TestWeb_CreateCertRequest_HTMX(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=h&domains=h.test&provider_kind=manual"
	req := httptest.NewRequest(http.MethodPost, "/web/cert-requests", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	h.CreateCertRequest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<tr>") {
		t.Fatal("expected table row fragment")
	}
}

func TestWeb_CreateCertRequest_validation(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("name=&domains="))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertRequest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestWeb_CreateCertRequest_badProvider(t *testing.T) {
	st := webTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, AuthCfg: config.AuthConfig{Mode: "disabled"}}
	form := "name=x&domains=y.z&provider_kind=invalid"
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.CreateCertRequest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestWeb_Routes(t *testing.T) {
	h := &Handlers{}
	r := h.Routes()
	if r == nil {
		t.Fatal("nil router")
	}
}
