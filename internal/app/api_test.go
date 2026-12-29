package app

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

func TestAPI_version(t *testing.T) {
	f := newAccessFixture(t)
	w := f.do(f.key(domain.DefaultTenant, domain.RoleViewer, nil), "GET /api/v1/version", "")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"version":"dev","api_version":"1.0"}` {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestAPI_suppliedSecret(t *testing.T) {
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(before)
	f := newAccessFixture(t)
	admin, tenant := f.key(domain.DefaultTenant, domain.RoleAdmin, nil), f.tenant("team")
	var answers strings.Builder
	secrets := []string{strings.Repeat("aB3_-", 9)[:43], strings.Repeat("Zy9-_", 13)[:64]}
	for i, path := range []string{"/credentials", "/tenants/" + string(tenant) + "/credentials"} {
		fields := `"name":"k","expires_at":"2099-01-01T00:00:00Z"`
		if i == 0 {
			fields += `,"role":"viewer"`
		}
		for _, header := range []http.Header{nil, once("k" + path)} {
			w := f.send(admin, "POST /api/v1"+path, `{`+fields+`,"secret":"`+secrets[i]+`"}`, header)
			answers.WriteString(w.Body.String())
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated || out["key"] != nil {
				t.Fatalf("%s: %d %s", path, w.Code, w.Body)
			}
			p, err := f.st.ValidateCredential(t.Context(), "ch_"+out["key_id"].(string)+"."+secrets[i])
			if err != nil || p.TenantID != []domain.TenantID{domain.DefaultTenant, tenant}[i] {
				t.Errorf("%s: %+v, %v", path, p, err)
			}
			if _, err := f.st.ValidateCredential(t.Context(), "ch_"+out["key_id"].(string)+"."+secrets[1-i]); err == nil {
				t.Errorf("%s: another secret works too", path)
			}
		}
		for _, bad := range []string{`""`, `"short"`, `"` + strings.Repeat("a", 42) + `"`, `"` + strings.Repeat("a", 65) + `"`, `"` + strings.Repeat("a", 42) + `."`, `"` + strings.Repeat("a", 43) + `\n"`, "7"} {
			w := f.do(admin, "POST /api/v1"+path, `{`+fields+`,"secret":`+bad+`}`)
			if w.Code != http.StatusBadRequest || len(bad) > 9 && strings.Contains(w.Body.String(), strings.Repeat("a", 9)) {
				t.Errorf("%s with %s: %d %s", path, bad, w.Code, w.Body)
			}
		}
	}
	answers.WriteString(f.do(admin, "GET /api/v1/credentials", "").Body.String())
	events, err := f.st.ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		for _, v := range e.Details {
			answers.WriteString(v)
		}
	}
	for _, s := range secrets {
		if strings.Contains(answers.String()+logs.String(), s) {
			t.Error("a secret was revealed")
		}
	}
}

func TestAPI_oneCredential(t *testing.T) {
	f := newAccessFixture(t)
	a := f.populate(domain.DefaultTenant, "a")
	const path = "GET /api/v1/credentials"
	get := func(route string, want int) string {
		t.Helper()
		w := f.do(a.key, route, "")
		if w.Code != want {
			t.Fatalf("%s: %d %s", route, w.Code, w.Body)
		}
		return strings.TrimSpace(w.Body.String())
	}
	id := a.ids["/api/v1/credentials"]
	one := get(path+"/"+id, http.StatusOK)
	if list := get(path+"?name=a", http.StatusOK); list != "["+one+"]" || !strings.Contains(one, id) || strings.Contains(one, `"key"`) {
		t.Errorf("one %s, list %s", one, list)
	}
	get(path+"/"+a.ids["/api/v1/consumers"], http.StatusNotFound)
	get(path+"/x", http.StatusBadRequest)
}

func TestAPI_authorityHasItsIssuer(t *testing.T) {
	f := newAccessFixture(t)
	a := f.populate(domain.DefaultTenant, "a")
	list := "GET /api/v1/issuers/" + a.ids["builtin"] + "/authorities"
	for _, route := range []string{list, list + "/" + a.ids["authority"]} {
		if w := f.do(a.key, route, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"issuer_id":"`+a.ids["builtin"]+`"`) {
			t.Errorf("%s: %d %s", route, w.Code, w.Body)
		}
	}
}

type panicking struct{ AppData }

type panickingTenant struct{ port.TenantStore }

func (p panicking) Tenant(id domain.TenantID) port.TenantStore {
	return panickingTenant{p.AppData.Tenant(id)}
}

func (panickingTenant) ListConsumers(context.Context) ([]domain.Consumer, error) {
	panic("a fault for this test")
}

func TestAPI_everyErrorIsJSON(t *testing.T) {
	f := newAccessFixtureWith(t, func(d AppData) AppData { return panicking{d} })
	key := f.key(domain.DefaultTenant, domain.RoleAdmin, nil)
	if w := f.do(key, "GET /api/v1/consumers", ""); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"code":"internal"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	// These are not in the document.
	for route, code := range map[string]string{"GET /api/v1/none": "not_found", "PUT /api/v1/consumers": "method_not_allowed"} {
		method, path, _ := strings.Cut(route, " ")
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		f.r.ServeHTTP(w, req)
		if !strings.Contains(w.Body.String(), `"code":"`+code+`"`) {
			t.Errorf("%s: %d %s", route, w.Code, w.Body)
		}
	}
}
