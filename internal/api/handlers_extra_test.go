package api

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/acmesvc"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

func apiTestStore(t *testing.T) *sqlstore.Store {
	t.Helper()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := sqlstore.Open("sqlite", "file:"+name+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	return sqlstore.New(db, "sqlite")
}

// serve runs the API for an administrator of the default tenant.
func serve(t *testing.T, st *sqlstore.Store) *httptest.Server {
	t.Helper()
	return serveStores(t, st, st)
}

// serveStores is serve with another way to reach the tenants' data.
func serveStores(t *testing.T, st *sqlstore.Store, stores port.Stores) *httptest.Server {
	t.Helper()
	h := (&Handlers{Stores: stores, Tenants: st, Audit: &audit.Logger{Repo: st}, ACME: &acmesvc.Service{Store: st}}).Routes()
	admin := domain.Principal{TenantID: domain.DefaultTenant, Role: domain.RoleAdmin, Actor: "alice"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), admin)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestHandlers_createCertificate_validation(t *testing.T) {
	st := apiTestStore(t)
	srv := serve(t, st)

	res, err := http.Post(srv.URL+"/certificates", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Post(srv.URL+"/certificates", "application/json", strings.NewReader(
		`{"name":"n","provider_kind":"bogus","domains":["x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res2.Body.Close() }()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res2.StatusCode)
	}
}

func TestHandlers_getCertificate(t *testing.T) {
	st := apiTestStore(t)
	srv := serve(t, st)

	id := uuid.New()
	res, err := http.Get(srv.URL + "/certificates/" + id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res.StatusCode)
	}

	res2, err := http.Get(srv.URL + "/certificates/not-a-uuid")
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
	req := &domain.Certificate{
		Name:         "m",
		ProviderKind: domain.ProviderKindManual,
		Domains:      []string{"csr.example"},
		Status:       domain.StatusDraft,
	}
	if err := st.Tenant(domain.DefaultTenant).CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	srv := serve(t, st)

	res, err := http.Post(srv.URL+"/certificates/"+req.ID.String()+"/csr", "application/json",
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
	req := &domain.Certificate{
		Name:         "a",
		ProviderKind: domain.ProviderKindACME,
		Domains:      []string{"a.com"},
		Status:       domain.StatusDraft,
	}
	if err := st.Tenant(domain.DefaultTenant).CreateCertificate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	srv := serve(t, st)
	res, err := http.Post(srv.URL+"/certificates/"+req.ID.String()+"/csr", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestHandlers_invalidJSON(t *testing.T) {
	st := apiTestStore(t)
	srv := serve(t, st)
	res, err := http.Post(srv.URL+"/certificates", "application/json", strings.NewReader(`{`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestHandlers_createCertificate_renewalFields(t *testing.T) {
	st := apiTestStore(t)
	srv := serve(t, st)
	post := func(body string) int {
		t.Helper()
		res, err := http.Post(srv.URL+"/certificates", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		return res.StatusCode
	}
	if got := post(`{"name":"bad","provider_kind":"acme","acme_provider":"letsencrypt","domains":["x"],"sunset_at":"tomorrow"}`); got != http.StatusBadRequest {
		t.Fatalf("invalid sunset_at: status %d", got)
	}
	if got := post(`{"name":"off","provider_kind":"acme","acme_provider":"letsencrypt","domains":["x"],"renewal_enabled":false}`); got != http.StatusCreated {
		t.Fatalf("status %d", got)
	}
	list, err := st.Tenant(domain.DefaultTenant).ListCertificates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].RenewalEnabled {
		t.Fatalf("renewal_enabled=false was not stored: %+v", list)
	}
}
