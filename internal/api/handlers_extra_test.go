package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/service/manual"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

func apiTestStore(t *testing.T) *sqlstore.Store {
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

func TestHandlers_createCertRequest_validation(t *testing.T) {
	st := apiTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: manual.NewSQLBacked(st)}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	res, err := http.Post(srv.URL+"/cert-requests", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Post(srv.URL+"/cert-requests", "application/json", strings.NewReader(
		`{"name":"n","provider_kind":"bogus","domains":["x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res2.StatusCode)
	}
}

func TestHandlers_getCertRequest(t *testing.T) {
	st := apiTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	id := uuid.New()
	res, err := http.Get(srv.URL + "/cert-requests/" + id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Get(srv.URL + "/cert-requests/not-a-uuid")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res2.StatusCode)
	}
}

func TestHandlers_generateCSR(t *testing.T) {
	st := apiTestStore(t)
	req := &domain.CertRequest{
		Name:         "m",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"csr.example"},
		Status:       domain.StatusDraft,
	}
	if err := st.CreateCertRequest(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: manual.NewSQLBacked(st)}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	res, err := http.Post(srv.URL+"/cert-requests/"+req.ID.String()+"/csr", "application/json",
		strings.NewReader(`{"key_type":"ec256"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	b, _ := io.ReadAll(res.Body)
	if !bytes.Contains(b, []byte("CERTIFICATE REQUEST")) {
		snippet := b
		if len(snippet) > 40 {
			snippet = snippet[:40]
		}
		t.Fatalf("expected CSR PEM, got %q", snippet)
	}
}

func TestHandlers_generateCSR_wrongProvider(t *testing.T) {
	st := apiTestStore(t)
	req := &domain.CertRequest{
		Name:         "a",
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"a.com"},
		Status:       domain.StatusDraft,
	}
	if err := st.CreateCertRequest(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: manual.NewSQLBacked(st)}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)
	res, err := http.Post(srv.URL+"/cert-requests/"+req.ID.String()+"/csr", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestHandlers_generateCSR_noManualService(t *testing.T) {
	st := apiTestStore(t)
	req := &domain.CertRequest{
		Name:         "m",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"x.com"},
		Status:       domain.StatusDraft,
	}
	if err := st.CreateCertRequest(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: nil}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)
	res, err := http.Post(srv.URL+"/cert-requests/"+req.ID.String()+"/csr", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestHandlers_invalidJSON(t *testing.T) {
	st := apiTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)
	res, err := http.Post(srv.URL+"/cert-requests", "application/json", strings.NewReader(`{`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func Test_toDTO(t *testing.T) {
	id := uuid.New()
	c := domain.CertRequest{
		ID: id, Name: "n", ProviderKind: domain.ProviderKindManual,
		Domains: []string{"d"}, Status: domain.StatusDraft,
	}
	d := toDTO(c)
	if d.ID != id.String() || d.Name != "n" {
		t.Fatalf("%+v", d)
	}
}

func Test_writeJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusTeapot, map[string]int{"a": 1})
	if rec.Code != http.StatusTeapot {
		t.Fatal(rec.Code)
	}
	var m map[string]int
	if err := json.NewDecoder(rec.Body).Decode(&m); err != nil || m["a"] != 1 {
		t.Fatalf("%v %v", err, m)
	}
}

func TestHandlers_createCertRequest_renewalFields(t *testing.T) {
	st := apiTestStore(t)
	h := &Handlers{Repo: st, Audit: &audit.Logger{Repo: st}, Manual: manual.NewSQLBacked(st)}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)
	post := func(body string) int {
		t.Helper()
		res, err := http.Post(srv.URL+"/cert-requests", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		return res.StatusCode
	}
	if got := post(`{"name":"bad","provider_kind":"acme","domains":["x"],"sunset_at":"tomorrow"}`); got != http.StatusBadRequest {
		t.Fatalf("invalid sunset_at: status %d", got)
	}
	if got := post(`{"name":"off","provider_kind":"acme","domains":["x"],"renewal_enabled":false}`); got != http.StatusCreated {
		t.Fatalf("status %d", got)
	}
	list, err := st.ListCertRequests(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].RenewalEnabled {
		t.Fatalf("renewal_enabled=false was not stored: %+v", list)
	}
}
