package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/clock"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
)

func TestAPI_deliveries(t *testing.T) {
	c, st := newClient(t)
	h := (&Handlers{Stores: st, Tenants: st, Audit: &audit.Logger{Repo: st}, Delivery: delivery.New(st, nil, clock.Real{}, true)}).Routes()
	admin := domain.Principal{TenantID: domain.DefaultTenant, Role: domain.RoleAdmin, Actor: "alice"}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), admin)))
	}))
	t.Cleanup(c.srv.Close)
	store := st.Tenant(domain.DefaultTenant)

	dest := c.create("/destinations", testVault)
	id := c.create("/certificates", manualCert("a", `,"destination_ids":["`+dest+`"]`))
	plain := c.create("/certificates", manualCert("b", ""))
	path := "/certificates/" + id
	states := func(want string) {
		t.Helper()
		got, _ := c.do("GET", path, "", 200)
		_, body := c.do("GET", "/certificates", "", 200)
		var list []certificateDTO
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			t.Fatal(err)
		}
		for _, cert := range list {
			if w := map[string]string{id: want, plain: ""}[cert.ID]; cert.DeliveryState != w {
				t.Errorf("list says %q, want %q", cert.DeliveryState, w)
			}
		}
		if got["delivery_state"] != want {
			t.Errorf("certificate says %v, want %s", got["delivery_state"], want)
		}
	}
	list := func(method, path string, status int) []deliveryDTO {
		t.Helper()
		_, body := c.do(method, path, "", status)
		var out []deliveryDTO
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	states("pending")
	if got := list("GET", path+"/deliveries", 200); len(got) != 1 || got[0].DestinationID != dest || got[0].State != "pending" || got[0].VersionID != "" || !got[0].Current {
		t.Errorf("got %+v", got)
	}
	c.do("POST", path+"/deliver", "", http.StatusBadRequest)
	c.do("POST", "/certificates/"+plain+"/deliver", "", http.StatusBadRequest)

	now := time.Now()
	v := &domain.CertificateVersion{CertificateID: uuid.MustParse(id), NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: []byte("k")}
	if err := store.InsertCertificateVersion(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	failed := &domain.Delivery{
		VersionID: v.ID, DestinationID: uuid.MustParse(dest), Path: "certs/a", DestinationRevision: 1, State: domain.DeliveryFailed, LastError: "permission denied",
	}
	if err := store.SaveDelivery(t.Context(), failed); err != nil {
		t.Fatal(err)
	}
	states("failed")
	got := list("GET", path+"/deliveries", 200)
	if len(got) != 1 || got[0].State != "failed" || got[0].LastError != "permission denied" || got[0].VersionID != v.ID.String() || !got[0].HasPrivateKey {
		t.Errorf("got %+v", got)
	}

	jobs := func() int {
		t.Helper()
		all, err := store.ListJobs(t.Context(), v.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}
	c.do("PATCH", path, `{"renewal_enabled":true}`, 200)
	if n := jobs(); n != 0 {
		t.Errorf("a change that has nothing to do with the failure queued %d jobs", n)
	}
	list("POST", path+"/deliver", http.StatusAccepted)
	if n := jobs(); n != 1 {
		t.Errorf("%d jobs after asking for a delivery", n)
	}
	c.do("PATCH", "/destinations/"+dest, `{"secrets":{"secret_id":"hush-2"}}`, 200)
	states("pending")

	// A refused login shows at the destination until its credentials change.
	refused := &domain.LoginAttempt{Role: uuid.New(), Credential: dest + ":2", At: now}
	if err := store.ReserveLogin(t.Context(), refused, func([]domain.LoginAttempt) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.LoginRefused(t.Context(), refused.ID, "invalid secret id", now); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.do("GET", "/destinations/"+dest, "", 200); got["login_error"] != "invalid secret id" {
		t.Errorf("got %v", got)
	}
	if got, _ := c.do("PATCH", "/destinations/"+dest, `{}`, 200); got["login_error"] != nil {
		t.Errorf("got %v", got)
	}
}

func TestAPI_currentVersion(t *testing.T) {
	c, st := newClient(t)
	store := st.Tenant(domain.DefaultTenant)
	id := c.create("/certificates", manualCert("a", ""))
	now := time.Now()
	path := "/certificates/" + id + "/versions/current"
	c.do("GET", path, "", http.StatusNotFound)
	for _, key := range []string{"first", "second"} {
		v := &domain.CertificateVersion{CertificateID: uuid.MustParse(id), NotBefore: now, NotAfter: now.Add(time.Hour), PrivateKeyPEM: []byte(key)}
		if err := store.InsertCertificateVersion(t.Context(), v); err != nil {
			t.Fatal(err)
		}
		if got, _ := c.do("GET", path, "", 200); got["id"] != v.ID.String() {
			t.Fatalf("got %v", got)
		}
		res, err := http.Get(c.srv.URL + path + "/private-key")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if got := res.Header.Get("X-Certificate-Version"); got != v.ID.String() {
			t.Errorf("the key says it belongs to %q", got)
		}
	}
	events, err := st.ListRecent(t.Context(), domain.DefaultTenant, 10)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	for _, e := range events {
		if e.Action == domain.AuditKeyRead {
			reads++
		}
	}
	if reads != 2 {
		t.Errorf("%d key reads in the audit log", reads)
	}
}

// countingStores counts how often the login attempts are loaded.
type countingStores struct {
	port.Stores
	loads *int
}

type countingStore struct {
	port.TenantStore
	loads *int
}

func (c countingStores) Tenant(id domain.TenantID) port.TenantStore {
	return countingStore{c.Stores.Tenant(id), c.loads}
}

func (c countingStore) ListLoginAttempts(ctx context.Context) ([]domain.LoginAttempt, error) {
	*c.loads++
	return c.TenantStore.ListLoginAttempts(ctx)
}

func TestAPI_loginErrorsAreLoadedOnce(t *testing.T) {
	c, st := newClient(t)
	for i := range 5 {
		c.create("/destinations", strings.Replace(testVault, `"vault"`, `"vault`+strconv.Itoa(i)+`"`, 1))
	}
	loads := 0
	h := (&Handlers{Stores: countingStores{st, &loads}, Tenants: st, Audit: &audit.Logger{Repo: st}}).Routes()
	admin := domain.Principal{TenantID: domain.DefaultTenant, Role: domain.RoleAdmin, Actor: "alice"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/destinations", nil)
	h.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), admin)))
	if w.Code != 200 || strings.Count(w.Body.String(), `"secrets_set"`) != 5 || loads != 1 {
		t.Errorf("status %d, loaded %d times", w.Code, loads)
	}
}
