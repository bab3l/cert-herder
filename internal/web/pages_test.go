package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
)

func (s *site) cert(id string) *domain.Certificate {
	s.Helper()
	c, err := s.data.GetCertificate(s.Context(), uuid.MustParse(id))
	s.must(err)
	return c
}

func TestCertificate_createAndEdit(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	c := s.cert(f.cert)
	sunset := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if len(c.Domains) != 2 || c.IssuerID == nil || c.ProfileID == nil || !c.RenewalEnabled ||
		*c.RenewalLeadSeconds != 10*daySeconds || !c.SunsetAt.Equal(sunset) {
		t.Fatalf("%+v", c)
	}
	s.contains(s.api("/certificates/"+f.cert), `"destination_ids":["`+f.destination)
	page := s.get("/web/certificates/" + f.cert)
	s.contains(page, "Waiting to be issued", "Waiting to be delivered to vault", "Test CA", "Renew now", "a.test", `hx-trigger="load delay:3s"`)
	s.contains(s.get("/web/certificates/"+f.cert+"/edit"), "a.test\nb.a.test", `value="10"`, `value="2099-01-01T00:00"`, `value="issuer:`+f.issuer+`" selected`, "checked")

	path := "/web/certificates/" + f.cert
	same := []string{"name", "site", "domains", "a.test", "source", "acme:letsencrypt", "challenge_type", "http-01"}
	s.contains(s.save(400, path, append(same, "lead_days", "soon", "sunset_at", "2099-02-02T10:00")...).Body.String(),
		"Enter a number of days", `value="soon"`, `value="2099-02-02T10:00"`, `value="acme:letsencrypt" selected`)
	s.contains(s.save(400, path, "name", "site", "domains", "a.test bad..name", "source", "manual").Body.String(), "Domain 2", "bad..name")
	s.save(http.StatusSeeOther, path, same...)
	c = s.cert(f.cert)
	if len(c.Domains) != 1 || c.IssuerID != nil || c.ProfileID != nil || c.RenewalEnabled || c.RenewalLeadSeconds != nil ||
		c.SunsetAt != nil || c.ACMEProvider != domain.ACMELetsEncrypt || c.ChallengeType != "http-01" {
		t.Fatalf("%+v", c)
	}
	s.lacks(s.api("/certificates/"+f.cert), f.destination)
	s.contains(s.get(path+"?done=saved"), `role="status">Saved.`)
	s.lacks(s.get(path+"?done=<b>x"), "<b>x")

	s.contains(s.post(409, "/web/certificates", "name", "site", "domains", "a.test", "source", "manual").Body.String(), "already exists", `value="site"`)
	s.contains(s.get(path+"/delete"), "cannot be undone")
	s.post(http.StatusSeeOther, path+"/delete")
	if w := s.send(httptest.NewRequest(http.MethodGet, path, nil)); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "does not exist") {
		t.Errorf("deleted: %d", w.Code)
	}
}

func TestCertificate_keepsWhatTheFormCannotShow(t *testing.T) {
	s := newSite(t)
	sunset := time.Date(2099, 1, 1, 0, 0, 7, 0, time.UTC)
	c := &domain.Certificate{
		Name: "odd", ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMECustom, CustomACMEURL: "https://own.test/dir", Domains: []string{"a.test"},
		Status: domain.StatusDraft, SunsetAt: &sunset, RenewalEnabled: true,
	}
	s.must(s.data.CreateCertificate(t.Context(), c))
	path := "/web/certificates/" + c.ID.String()
	s.contains(s.get(path), "https://own.test/dir")
	s.contains(s.get(path+"/edit"), `value="acme:custom" selected`)
	s.save(http.StatusSeeOther, path, "name", "odd2", "domains", "a.test", "source", "acme:custom", "sunset_at", "2099-01-01T00:00")
	if got := s.cert(c.ID.String()); got.CustomACMEURL != c.CustomACMEURL || !got.SunsetAt.Equal(sunset) || got.Name != "odd2" {
		t.Errorf("%+v", got)
	}
}

func TestCertificate_actions(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	path := "/web/certificates/" + f.cert
	kinds := func() map[domain.JobKind]int {
		n := map[domain.JobKind]int{}
		var jobs []job
		s.must(json.Unmarshal([]byte(s.api("/certificates/"+f.cert+"/jobs")), &jobs))
		for _, j := range jobs {
			n[domain.JobKind(j.Kind)]++
		}
		return n
	}
	before := kinds()
	if before[domain.JobCertIssue] != 1 {
		t.Fatalf("creating queued %v", before)
	}
	s.post(http.StatusSeeOther, path+"/deliver")
	if got := kinds(); got["delivery.deliver"] == 0 {
		t.Errorf("jobs: %v", got)
	}
	s.post(http.StatusSeeOther, path+"/issue") // is one job with the first
	w := s.send(httptest.NewRequest(http.MethodGet, path+"/versions/"+f.version+"/download?part=full", nil))
	if w.Header().Get("Content-Disposition") != `attachment; filename="site-1-fullchain.pem"` || strings.Count(w.Body.String(), "BEGIN CERTIFICATE") != 2 {
		t.Errorf("%v %s", w.Header(), w.Body)
	}
	for part, want := range map[string]string{"certificate": "site-1.crt", "chain": "site-1-chain.pem"} {
		w := s.send(httptest.NewRequest(http.MethodGet, path+"/versions/"+f.version+"/download?part="+part, nil))
		if !strings.Contains(w.Header().Get("Content-Disposition"), want) || strings.Count(w.Body.String(), "BEGIN CERTIFICATE") != 1 {
			t.Errorf("%s: %v %s", part, w.Header(), w.Body)
		}
	}
}

// api reads from the API as the user.
func (s *site) api(path string) string {
	s.Helper()
	c := &call{Request: httptest.NewRequest(http.MethodGet, "/", nil), h: s.h}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request = r.WithContext(auth.WithPrincipal(r.Context(), s.who))
	var b []byte
	s.must(c.api(http.MethodGet, path, nil, &b))
	return string(b)
}

func TestCertificate_whatCanChangeWhilePolling(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	path := "/web/certificates/" + f.cert
	s.save(http.StatusSeeOther, path, "name", "site", "domains", "a.test", "source", "manual", "destination_ids", f.destination)
	s.post(http.StatusSeeOther, path+"/deliver")
	page := s.get(path)
	s.contains(page, `hx-select-oob="#state,#current"`, `name="key_type"`)
	_, current, _ := strings.Cut(page, `id="current"`)
	current, _, _ = strings.Cut(current, "</section>")
	s.contains(current, "SHA-256")
	s.lacks(current, "<form", "<details")
}

func TestCertificate_withoutChain(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	path := "/web/certificates/" + f.cert
	if n := strings.Count(s.get(path), "Chain only"); n != 2 { // current version and history
		t.Errorf("%d links to the chain", n)
	}
	leaf := certtest.Server(t, certtest.CA(t, nil, "Test CA"), "a.test")
	s.must(s.data.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
		CertificateID: uuid.MustParse(f.cert), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(),
	}))
	if n := strings.Count(s.get(path), "Chain only"); n != 1 {
		t.Errorf("%d links to the chain, want that of the older version", n)
	}
}

func TestDays(t *testing.T) {
	for in, want := range map[string]int{"30": 30 * daySeconds, "0.5": daySeconds / 2, "3650": 3650 * daySeconds, "0": 0, "-1": 0, "3651": 0, "x": 0, "NaN": 0} {
		got, err := fromDays(in)
		if want == 0 && err == nil || want != 0 && (err != nil || *got != want) {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestUpload(t *testing.T) {
	s := newSite(t)
	id := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "manual", "domains", "a.test", "source", "manual", "issue", "on"))
	path := "/web/certificates/" + id
	s.contains(s.get(path), "Nothing was uploaded yet", "Upload new version")
	s.contains(s.upload(400, path+"/upload", nil).Body.String(), "Choose at least one file")

	ca := certtest.CA(t, nil, "Test CA")
	leaf := certtest.Server(t, ca, "a.test")
	other := certtest.Server(t, ca, "b.test")
	s.contains(s.upload(400, path+"/upload", map[string][]byte{"b.der": other.Raw}, "key_exposed", "on").Body.String(), `role="alert"`, `name="key_exposed" checked`)
	files := map[string][]byte{"cert.der": leaf.Raw, "ca.pem": ca.PEM(), "key.pem": leaf.KeyPEM(t)}
	w := s.upload(http.StatusSeeOther, path+"/upload", files)
	s.contains(w.Header().Get("Location"), "done=uploaded")
	w = s.upload(http.StatusSeeOther, path+"/upload", files)
	s.contains(w.Header().Get("Location"), "done=uploaded-present")
	page := s.get(path)
	s.contains(page, "Test CA", "Private key", "not renewed automatically")

	csr := s.post(http.StatusOK, path+"/csr", "key_type", "ec256")
	if !strings.Contains(csr.Body.String(), "BEGIN CERTIFICATE REQUEST") || strings.Contains(csr.Body.String(), "PRIVATE") {
		t.Errorf("CSR: %s", csr.Body)
	}
	s.contains(s.upload(http.StatusRequestEntityTooLarge, path+"/upload", map[string][]byte{"big": make([]byte, maxFiles+maxForm)}).Body.String(), "5 MB")
}

func TestImport(t *testing.T) {
	s := newSite(t)
	leaf := certtest.Server(t, nil, "shop.test")
	files := map[string][]byte{"shop.pem": append(leaf.PEM(), leaf.KeyPEM(t)...)}
	s.contains(s.upload(http.StatusOK, "/web/certificates/import", files, "dry_run", "on").Body.String(), "Nothing was stored", "Would be created", "shop.test")
	s.lacks(s.get("/"), "shop.test")
	s.contains(s.upload(http.StatusOK, "/web/certificates/import", files).Body.String(), "Created", "/web/certificates/")
	s.contains(s.get("/"), "shop.test")
	s.contains(s.upload(http.StatusOK, "/web/certificates/import", files).Body.String(), "Already stored")
}

func TestInventory(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	issuer := func() *domain.Issuer {
		i, err := s.data.GetIssuer(t.Context(), uuid.MustParse(f.issuer))
		s.must(err)
		return i
	}
	path := "/web/issuers/" + f.issuer
	s.contains(s.get(path), "https://ca.test/dir", `value="kid"`, "never shown")
	s.contains(s.post(409, path+"/delete").Body.String(), "still in use")
	// An empty secret keeps the stored one, and no key ID removes it.
	s.save(http.StatusSeeOther, path, "name", "ca2", "config.directory_url", "https://ca.test/dir", "config.eab_key_id", "kid")
	if i := issuer(); i.Name != "ca2" || len(i.Secrets) == 0 {
		t.Errorf("%+v", i)
	}
	s.save(http.StatusSeeOther, path, "name", "ca2", "config.directory_url", "https://ca.test/dir")
	if i := issuer(); strings.Contains(s.get(path), "never shown") || strings.Contains(string(i.Config), "kid") {
		t.Errorf("%+v", i)
	}

	path = "/web/destinations/" + f.destination
	get := func() *domain.Destination {
		d, err := s.data.GetDestination(t.Context(), uuid.MustParse(f.destination))
		s.must(err)
		return d
	}
	revision := get().Revision
	s.post(http.StatusSeeOther, path+"/retry")
	if d := get(); d.Revision == revision || len(d.Secrets) == 0 {
		t.Errorf("retry: %+v", d)
	}
	s.contains(s.save(400, path, "name", "vault", "config.address", "https://other.test", "config.mount", "kv", "config.path_template", "{name}",
		"config.auth.method", "token").Body.String(), "https://other.test", `role="alert"`)
	// The other method has its own secret.
	s.save(http.StatusSeeOther, path, "name", "vault", "config.address", "https://vault.test", "config.mount", "kv", "config.path_template", "{name}",
		"config.auth.method", "approle", "config.auth.role_id", "role", "secret", "new")

	path = "/web/profiles/" + f.profile
	s.contains(s.get(path), `value="20"`)
	s.save(http.StatusSeeOther, path, "name", "web", "usage", "both", "key_type", "ec384", "name_patterns", "*.a.test\na.test", "lifetime_seconds", "0.5", "reuse_key", "on")
	p, err := s.data.GetProfile(t.Context(), uuid.MustParse(f.profile))
	s.must(err)
	if len(p.NamePatterns) != 2 || p.RenewalLeadSeconds != nil || *p.LifetimeSeconds != daySeconds/2 || !p.ReuseKey {
		t.Errorf("%+v", p)
	}
	s.contains(s.get(path), "checked", `value="0.5"`)
	s.save(http.StatusSeeOther, "/web/dns-zones/"+f.zone, "domain", "a.test", "hosted_zone_id", "Z2")
	s.post(http.StatusSeeOther, "/web/dns-zones/"+f.zone+"/delete")
	s.lacks(s.get("/web/dns-zones"), f.zone)
}

// Two people open the same form, and the second one to save must not undo what the first one did.
func TestEdit_fromAnOldPage(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	type edit struct {
		path          string
		first, second []string
		want          []string
	}
	vault := []string{"config.address", "https://vault.test", "config.mount", "kv", "config.path_template", "{name}", "config.auth.method", "token"}
	for _, e := range []edit{
		{
			"/web/certificates/" + f.cert,
			[]string{"name", "site", "domains", "a.test", "source", "issuer:" + f.issuer},
			[]string{"name", "site", "domains", "a.test", "source", "manual", "destination_ids", f.destination, "renewal_enabled", "on"},
			[]string{"Destinations", `data-label="Stored now">Nothing`, `data-label="In your form">vault`, "I request it from a CA myself", `value="manual" selected`},
		},
		{
			"/web/issuers/" + f.issuer,
			[]string{"name", "first", "config.directory_url", "https://ca.test/dir", "config.eab_key_id", "kid"},
			[]string{"name", "second", "config.directory_url", "https://ca.test/dir", "config.eab_key_id", "kid", "secrets.eab_hmac", accountKey},
			[]string{`data-label="Stored now">first`, `data-label="In your form">second`, `value="second"`, "Enter the secret again"},
		},
		{
			"/web/profiles/" + f.profile,
			[]string{"name", "web", "usage", "server", "key_type", "ec384", "name_patterns", "a.test"},
			[]string{"name", "web", "usage", "server", "key_type", "ec256", "name_patterns", "**\r\nb.test"},
			[]string{`data-label="Stored now">ECDSA P-384`, `data-label="In your form">**, b.test`},
		},
		{
			"/web/dns-zones/" + f.zone,
			[]string{"domain", "a.test", "hosted_zone_id", "Z2"},
			[]string{"domain", "a.test", "hosted_zone_id", "Z3"},
			[]string{`data-label="Stored now">Z2`, `data-label="In your form">Z3`},
		},
		{
			"/web/destinations/" + f.destination,
			append(vault, "name", "first"),
			append(vault, "name", "second"),
			[]string{`data-label="Stored now">first`, `data-label="In your form">second`},
		},
	} {
		page := e.path
		if strings.HasPrefix(page, "/web/certificates/") {
			page += "/edit"
		}
		old := revisionField.FindStringSubmatch(s.get(page))[1]
		s.save(http.StatusSeeOther, e.path, e.first...)
		stored := s.get(page)
		answer := s.post(http.StatusConflict, e.path, append(e.second, "revision", old)...).Body.String()
		s.contains(answer, append(e.want, "Nothing was saved")...)
		s.lacks(answer, accountKey, vaultToken)
		if s.get(page) != stored {
			t.Errorf("%s: the old form was stored", e.path)
		}
		s.post(http.StatusConflict, e.path, e.second...) // without a revision
		// After seeing that, saving again is a decision.
		s.post(http.StatusSeeOther, e.path, append(e.second, "revision", revisionField.FindStringSubmatch(answer)[1])...)
		// The second request of a double click finds everything as it was sent, except that nobody can tell for secrets.
		twice := http.StatusSeeOther
		if slices.Contains(e.second, accountKey) {
			twice = http.StatusConflict
		}
		s.post(twice, e.path, append(e.second, "revision", old)...)
	}
}

func TestAPIKeys(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	for expires, want := range map[string]string{"": "expiry time", "tomorrow": "Enter the time as", "2001-01-01T00:00": "expiry time"} {
		s.contains(s.post(400, "/web/api-keys", "name", "k", "role", "admin", "expires_at", expires).Body.String(), `role="alert"`, want, `value="k"`, `value="admin" selected`)
	}
	path := "/web/api-keys/" + f.key + "/revoke"
	s.contains(s.get(path), "Revoke the API key robot?")
	s.post(http.StatusSeeOther, path)
	s.contains(s.get("/web/api-keys"), "Revoked")
	s.contains(s.get("/web/audit"), "credential.revoke", "alice")
}
