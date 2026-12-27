package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestRoutes_permissions(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	// Who may use each route: a(dmin), o(perator), v(iewer). A consumer has no use for these pages.
	const cert = "/web/certificates/{id}"
	want := map[string]string{
		"GET /": "aov", "GET " + cert: "aov", "GET " + cert + "/versions/{version_id}/download": "aovc",
		"GET /web/certificates/new": "ao", "POST /web/certificates": "ao", "GET /web/certificates/import": "ao", "POST /web/certificates/import": "ao",
		"POST " + cert: "ao", "GET " + cert + "/edit": "ao", "POST " + cert + "/issue": "ao", "POST " + cert + "/deliver": "ao", "POST " + cert + "/csr": "ao",
		"GET " + cert + "/upload": "ao", "POST " + cert + "/upload": "ao", "GET " + cert + "/delete": "ao", "POST " + cert + "/delete": "ao",
		"GET " + cert + "/versions/{version_id}/private-key": "ac", "POST " + cert + "/versions/{version_id}/private-key": "ac",
		"GET /web/api-keys": "a", "POST /web/api-keys": "a", "GET /web/api-keys/{id}/revoke": "a", "POST /web/api-keys/{id}/revoke": "a", "GET /web/audit": "a",
		"POST /web/destinations/{id}/retry": "a",
	}
	for _, kind := range []string{"issuers", "profiles", "dns-zones", "destinations"} {
		base := "/web/" + kind
		want["GET "+base], want["GET "+base+"/{id}"] = "aov", "aov"
		for _, r := range []string{"POST " + base, "GET " + base + "/new", "POST " + base + "/{id}", "GET " + base + "/{id}/delete", "POST " + base + "/{id}/delete"} {
			want[r] = "a"
		}
	}
	other := &domain.Tenant{Name: "other"}
	s.must(s.st.CreateTenant(t.Context(), other))
	for _, rt := range s.h.routes() {
		name := rt.method + " " + rt.path
		allowed := want[name]
		if allowed == "" {
			t.Errorf("%s is new: say who may use it", name)
		}
		delete(want, name)
		for role, letter := range map[domain.Role]string{domain.RoleOperator: "o", domain.RoleViewer: "v", domain.RoleConsumer: "c"} {
			s.as(role)
			// An ID that does not exist, so that nothing changes.
			path := strings.NewReplacer("{id}", uuid.NewString(), "{version_id}", uuid.NewString()).Replace(rt.path)
			if w := s.send(httptest.NewRequest(rt.method, path, nil)); (w.Code == http.StatusForbidden) == strings.Contains(allowed, letter) {
				t.Errorf("%s as %s: status %d", name, role, w.Code)
			}
		}
		if strings.Contains(rt.path, "{") {
			s.as(domain.RoleAdmin)
			s.who.TenantID = other.ID
			if w := s.send(httptest.NewRequest(rt.method, f.path(rt.path), nil)); w.Code != http.StatusNotFound {
				t.Errorf("%s from another tenant: status %d", name, w.Code)
			}
		}
	}
	for name := range want {
		t.Errorf("%s no longer exists", name)
	}

	s.as(domain.RoleViewer)
	page := s.get("/web/certificates/" + f.cert)
	s.lacks(page, "Renew now", "Deliver again", "/delete", "/private-key", "/web/api-keys", "/web/audit")
	s.lacks(s.get("/web/issuers/"+f.issuer), "Save", "/delete")
}

func TestPages_haveNoSecretsAndNoInlineCode(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	pages := s.pages(f)
	// Forms that were refused are pages too.
	pages["issuer again"] = s.post(400, "/web/issuers", "name", "x y", "config.directory_url", "https://ca.test", "secrets.eab_hmac", "typed-secret").Body.String()
	s.contains(pages["issuer again"], "https://ca.test", "x y", "Enter the secret again")
	pages["destination again"] = s.post(400, "/web/destinations/"+f.destination, "name", "x y", "secret", "typed-secret").Body.String()
	pages["import again"] = s.post(400, "/web/certificates/import", "name", "x y", "pem", "typed-secret", "password", "typed-secret").Body.String()
	inline := regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|<script[^>]*></script[^>]*>|javascript:|hx-on|hx-vals|hx-headers`)
	script := `<script src="` + htmxFile + `" defer></script>`
	for path, page := range pages {
		for _, secret := range append(f.secrets, "typed-secret") {
			if strings.Contains(page, secret) {
				t.Errorf("%s shows the secret %s", path, secret)
			}
		}
		if strings.Count(page, "<script") != 1 || !strings.Contains(page, script) {
			t.Errorf("%s has other scripts", path)
		}
		if m := inline.FindString(strings.Replace(page, script, "", 1)); m != "" {
			t.Errorf("%s has inline code: %s", path, m)
		}
	}
	s.contains(pages["/web/destinations/{id}"], "One is stored and is never shown")
}

func TestPages_escapeHostileText(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	const evil = `"><script>alert(1)</script><img src=x onerror=alert(1)>'`
	s.must(s.data.SaveDelivery(t.Context(), &domain.Delivery{
		VersionID: uuid.MustParse(f.version), DestinationID: uuid.MustParse(f.destination), State: domain.DeliveryFailed, LastError: evil,
		Path: "site", DestinationRevision: 1,
	}))
	_, err := s.data.CreateCredential(t.Context(), &domain.Credential{Name: evil, Role: domain.RoleViewer, ExpiresAt: time.Now().AddDate(1, 0, 0)})
	s.must(err)
	s.must(s.h.Audit.Log(t.Context(), domain.DefaultTenant, domain.AuditEvent{Actor: evil, Action: "x", ResourceType: evil, ResourceID: evil, Details: map[string]string{evil: evil}}))
	pages := s.pages(f)
	pages["search"] = s.get("/?q=" + url.QueryEscape(evil))
	pages["form"] = s.post(400, "/web/certificates", "name", evil, "domains", evil, "source", "manual").Body.String()
	pages["login"] = func() string {
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, formRequest("/web/login", url.Values{"username": {evil}, "password": {"x"}, "next": {"/" + evil}}))
		return w.Body.String()
	}()
	for path, page := range pages {
		s.lacks(page, "<script>alert", "<img src=x")
		if path == "/web/certificates/{id}" || path == "/web/audit" || path == "/web/api-keys" || path == "search" || path == "form" || path == "login" || path == "/" {
			s.contains(page, "&lt;script&gt;")
		}
	}
}

func (s *site) login(cookie *http.Cookie, password string) *httptest.ResponseRecorder {
	r := formRequest("https://certs.test/web/login", url.Values{"username": {"alice"}, "password": {password}, "next": {"/web/issuers"}})
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, r)
	return w
}

func (s *site) with(cookie *http.Cookie, r *http.Request) *httptest.ResponseRecorder {
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, r)
	return w
}

func TestLogin(t *testing.T) {
	s := newSite(t)
	bad := s.login(nil, "wrong")
	if bad.Code != http.StatusUnauthorized || len(bad.Result().Cookies()) != 0 {
		t.Fatalf("wrong password: %d %v", bad.Code, bad.Result().Cookies())
	}
	s.contains(bad.Body.String(), `value="alice"`, "Invalid username or password")
	s.lacks(bad.Body.String(), "wrong")

	w := s.login(nil, "right")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/web/issuers" {
		t.Fatalf("status %d to %q", w.Code, w.Header().Get("Location"))
	}
	first := w.Result().Cookies()[0]
	if !first.Secure || !first.HttpOnly || first.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie: %+v", first)
	}
	page := func(c *http.Cookie) int { return s.with(c, httptest.NewRequest(http.MethodGet, "/", nil)).Code }
	if page(first) != http.StatusOK || page(nil) != http.StatusSeeOther {
		t.Error("the session does not decide")
	}

	// A token from before the login must not be the one that is signed in.
	second := s.login(first, "right").Result().Cookies()[0]
	if second.Value == first.Value || page(first) == http.StatusOK || page(second) != http.StatusOK {
		t.Error("the login kept the old session")
	}
	out := s.with(second, httptest.NewRequest(http.MethodPost, "/web/logout", nil))
	if out.Code != http.StatusSeeOther || page(second) == http.StatusOK {
		t.Errorf("logout: %d, then %d", out.Code, page(second))
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("HX-Request", "true")
	if w := s.with(nil, r); w.Code != http.StatusUnauthorized || w.Header().Get("HX-Refresh") != "true" {
		t.Errorf("htmx without a session: %d %v", w.Code, w.Header())
	}
}

func TestMount_headersAndOtherSites(t *testing.T) {
	s := newSite(t)
	cookie := s.login(nil, "right").Result().Cookies()[0]
	for _, path := range []string{"/", "/web/login", "/web/certificates/new", "/web/certificates/none", "/web/api-keys"} {
		w := s.with(cookie, httptest.NewRequest(http.MethodGet, path, nil))
		h := w.Header()
		if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s: %v", path, h)
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: policy %q", path, csp)
		}
	}
	for _, rt := range append(s.h.routes(), route{method: http.MethodPost, path: "/web/login"}, route{method: http.MethodPost, path: "/web/logout"}) {
		if rt.method != http.MethodPost {
			continue
		}
		path := "http://internal:8080" + strings.NewReplacer("{id}", uuid.NewString(), "{version_id}", uuid.NewString()).Replace(rt.path)
		for name, headers := range map[string]map[string]string{
			"fetch metadata": {"Sec-Fetch-Site": "cross-site"}, "sibling": {"Sec-Fetch-Site": "same-site"}, "origin": {"Origin": "https://evil.test"},
		} {
			r := formRequest(path, url.Values{"username": {"alice"}, "password": {"right"}})
			for k, v := range headers {
				r.Header.Set(k, v)
			}
			if w := s.with(cookie, r); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "nothing was done") || len(w.Result().Cookies()) != 0 {
				t.Errorf("%s, %s: status %d", rt.path, name, w.Code)
			}
		}
	}
	// The proxy may change the Host header, so the public address is accepted by name.
	r := formRequest("http://internal:8080/web/profiles", url.Values{"name": {"p"}, "usage": {"server"}, "key_type": {"ec256"}, "name_patterns": {"**"}})
	r.Header.Set("Origin", "https://certs.test")
	if w := s.with(cookie, r); w.Code != http.StatusSeeOther {
		t.Errorf("own origin: %d %s", w.Code, w.Body)
	}
}

func TestStatic(t *testing.T) {
	s := newSite(t)
	for path, kind := range map[string]string{htmxFile: "text/javascript", "/web/static/app.css": "text/css", "/web/static/icon.svg": "image/svg+xml"} {
		w := s.with(nil, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), kind) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("If-None-Match", w.Header().Get("ETag"))
		if w := s.with(nil, r); w.Code != http.StatusNotModified {
			t.Errorf("%s again: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/web/static/README.md", "/web/static/..%2fstatic.go", "/web/static/none"} {
		if w := s.with(nil, httptest.NewRequest(http.MethodGet, path, nil)); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(htmxConfig), &settings); err != nil || settings["historyCacheSize"] != 0.0 || settings["allowEval"] != false {
		t.Errorf("%v %v", settings, err)
	}
}

func TestPrivateKey(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	path := "/web/certificates/" + f.cert + "/versions/" + f.version + "/private-key"
	reads := func() (n int) {
		events, err := s.st.ListRecent(t.Context(), domain.DefaultTenant, 100)
		s.must(err)
		for _, e := range events {
			if e.Action == domain.AuditKeyRead && e.Actor == "alice" {
				n++
			}
		}
		return n
	}
	s.contains(s.get(path), "Download the private key of site?")
	s.contains(s.post(http.StatusBadRequest, path).Body.String(), "Tick the box")
	if reads() != 0 {
		t.Error("asking counts as a download")
	}
	w := s.post(http.StatusOK, path, "confirm", "yes")
	if !strings.Contains(w.Body.String(), "PRIVATE KEY") || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="site-1.key"` || reads() != 1 {
		t.Errorf("%v, %d reads", w.Header(), reads())
	}
}

func TestServe_withoutPrincipal(t *testing.T) {
	s := newSite(t)
	w := httptest.NewRecorder()
	s.direct.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status %d", w.Code)
	}
}
