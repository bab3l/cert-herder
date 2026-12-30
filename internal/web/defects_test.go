package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/domain"
	buildversion "github.com/bab3l/cert-herder/internal/version"
)

// expiring adds a manual certificate whose current version has this long left.
func (s *site) expiring(name string, left time.Duration) *domain.Certificate {
	s.Helper()
	c := &domain.Certificate{Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{name}, Status: domain.StatusIssued}
	s.must(s.data.CreateCertificate(s.Context(), c))
	s.must(s.data.InsertCertificateVersion(s.Context(), &domain.CertificateVersion{
		CertificateID: c.ID, NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().Add(left),
	}))
	return c
}

func TestOverview_mostUrgentFirst(t *testing.T) {
	s := newSite(t)
	s.manyCertificates(480)
	for i, name := range []string{"a-22d", "b-5d", "c-15d", "d-25d", "e-8d", "f-12d"} {
		s.expiring(name, time.Duration([]int{22, 5, 15, 25, 8, 12}[i])*24*time.Hour)
	}
	s.expiring("zz-hour", time.Hour)
	for path, want := range map[string][]string{
		"/":                {"zz-hour", "b-5d", "e-8d", "f-12d", "c-15d"},
		"/?state=expiring": {"zz-hour", "b-5d", "e-8d", "f-12d", "c-15d", "a-22d", "d-25d"},
	} {
		page := s.get(path)
		_, page, _ = strings.Cut(page, `</form>`)
		if path == "/" {
			_, page, _ = strings.Cut(s.get(path), "Expires soon, and no renewal")
			page, _, _ = strings.Cut(page, "</ul>")
		}
		at := -1
		for _, name := range want {
			i := strings.Index(page, ">"+name+"<")
			if i < 0 {
				i = strings.Index(page, name)
			}
			if i <= at {
				t.Errorf("%s: %s is not in its place", path, name)
			}
			at = i
		}
	}
}

var onceField = regexp.MustCompile(`name="once" value="([^"]+)"`)

func TestAPIKeys_reloadMakesNoSecondKey(t *testing.T) {
	s := newSite(t)
	m := onceField.FindStringSubmatch(s.get("/web/api-keys"))
	if m == nil {
		t.Fatal("the form cannot be told from another")
	}
	fields := []string{"name", "k", "role", "admin", "expires_at", "2099-01-01T00:00", "once", m[1]}
	first := s.post(http.StatusOK, "/web/api-keys", fields...).Body.String()
	_, key, _ := strings.Cut(first, `<pre class="secret">`)
	key, _, _ = strings.Cut(key, "<")
	if !strings.HasPrefix(key, "ch_") {
		t.Fatalf("no key: %s", first)
	}
	again := s.post(http.StatusSeeOther, "/web/api-keys", fields...)
	s.lacks(again.Body.String(), key)
	s.contains(s.get(again.Header().Get("Location")), "shown only once")
	keys, err := s.data.ListCredentials(t.Context())
	s.must(err)
	if len(keys) != 1 {
		t.Errorf("%d keys", len(keys))
	}
	// Another form makes another key.
	next := onceField.FindStringSubmatch(s.get("/web/api-keys"))[1]
	fields[len(fields)-1] = next
	s.post(http.StatusOK, "/web/api-keys", fields...)
}

func TestLogin_formAfterSessionEnded(t *testing.T) {
	s := newSite(t)
	const form = "/web/api-keys"
	for _, tc := range []struct{ name, path, referer, next string }{
		{"from the page of the form", form, "https://certs.test" + form, form},
		{"from a page that only a POST makes", "/web/certificates", "https://certs.test/web/certificates", "/web/certificates/new"},
		{"without a referrer", "/web/api-keys", "", "/web/api-keys"},
		{"a form on another page", "/web/certificates/" + uuid.NewString() + "/issue", "https://certs.test/web/issuers", "/web/issuers"},
		{"a referrer that leads elsewhere", "/web/api-keys", "https://certs.test//evil.test/x", "/web/api-keys"},
	} {
		r := formRequest("https://certs.test"+tc.path, url.Values{"name": {"typed-secret"}})
		r.Header.Set("Referer", tc.referer)
		w := s.with(nil, r)
		to, err := url.Parse(w.Header().Get("Location"))
		s.must(err)
		if w.Code != http.StatusSeeOther || to.Path != "/web/login" || to.Query().Get("next") != tc.next || to.Query().Get("ended") == "" {
			t.Errorf("%s: %d to %q", tc.name, w.Code, to)
		}
		s.lacks(to.String(), "typed-secret")
		page := s.with(nil, httptest.NewRequest(http.MethodGet, to.String(), nil)).Body.String()
		s.contains(page, "nothing was saved", `name="next" value="`+tc.next+`"`)
	}
	s.lacks(s.with(nil, httptest.NewRequest(http.MethodGet, "/web/login", nil)).Body.String(), "nothing was saved")
}

func TestCertificate_pollingRefreshesAllThatChanges(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	path := "/web/certificates/" + f.cert
	s.save(http.StatusSeeOther, path, "name", "site", "domains", "a.test", "source", "manual", "destination_ids", f.destination)
	s.post(http.StatusSeeOther, path+"/deliver")
	page := s.get(path + "?done=deliver")
	s.contains(page, `hx-select-oob="#state,#current,#history"`, `id="history"`, `hx-trigger="load delay:3s, retry"`,
		`hx-get="`+path+`?done=deliver"`, "This page shows the progress")

	// Once nothing is going on, the answer to a poll takes the notice away.
	quiet := "/web/certificates/" + s.expiring("quiet", 100*24*time.Hour).ID.String()
	s.contains(s.get(quiet), `id="history"`, `id="notice"`)
	full := s.get(quiet + "?done=deliver")
	s.contains(full, "Delivery requested.")
	s.lacks(full, "shows the progress", "hx-swap-oob")
	r := httptest.NewRequest(http.MethodGet, quiet+"?done=deliver", nil)
	r.Header.Set("HX-Request", "true")
	poll := s.send(r).Body.String()
	s.contains(poll, `<div id="notice" hx-swap-oob="true"></div>`)
	s.lacks(poll, "Delivery requested")
}

func TestPages_sayWhenAnUpdateFails(t *testing.T) {
	s := newSite(t)
	s.contains(s.get("/"), `<script src="`+appFile+`" defer></script>`, `id="offline" class="notice bad" role="alert" hidden`)
	w := s.with(nil, httptest.NewRequest(http.MethodGet, appFile, nil))
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Content-Type"))
	}
	s.contains(w.Body.String(), "htmx:sendError", "htmx:responseError")
}

func TestDestinations_noGreenWithoutEvidence(t *testing.T) {
	s := newSite(t)
	s.fill()
	page := s.get("/web/destinations")
	s.contains(page, "No login refused", "badge neutral")
	s.lacks(page, "badge good")
}

func TestOverview_revokedAndEnded(t *testing.T) {
	s := newSite(t)
	s.expiring("gone", 100*24*time.Hour)
	c := &domain.Certificate{Name: "withdrawn", ProviderKind: domain.ProviderKindManual, Domains: []string{"a.test"}, Status: domain.StatusIssued}
	s.must(s.data.CreateCertificate(t.Context(), c))
	s.must(s.data.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
		CertificateID: c.ID, NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
	}))
	now := time.Now()
	if ok, err := s.data.ClaimRenewal(t.Context(), c.ID, now, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s.must(s.data.FinishRenewal(t.Context(), c.ID, now, domain.StatusRevoked, 0, nil))
	sunset := time.Now().AddDate(0, 0, -2)
	e := &domain.Certificate{Name: "retired", ProviderKind: domain.ProviderKindManual, Domains: []string{"b.test"}, Status: domain.StatusIssued, SunsetAt: &sunset}
	s.must(s.data.CreateCertificate(t.Context(), e))
	s.must(s.data.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
		CertificateID: e.ID, NotBefore: time.Now().AddDate(0, 0, -9), NotAfter: time.Now().AddDate(0, 0, -1),
	}))
	page := s.get("/")
	s.contains(page, "Nothing needs attention", "1 revoked certificate", `href="/?state=revoked#all"`, `value="revoked"`, `value="ended"`)
	for state, name := range map[string]string{"revoked": "withdrawn", "ended": "retired"} {
		list := s.get("/?state=" + state)
		s.contains(list, "1 certificate of 3", name)
	}
}

func TestPages_showTheVersion(t *testing.T) {
	s := newSite(t)
	old := buildversion.Version
	t.Cleanup(func() { buildversion.Version = old })
	buildversion.Version = "9.8.7-test"
	s.contains(s.get("/"), "<footer>cert-herder 9.8.7-test</footer>")
}
