package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/certtest"
	chcrypto "github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// builtin creates a built-in issuer through the form, and returns its page and ID.
func (s *site) builtin(name string) (string, string) {
	s.Helper()
	w := s.post(http.StatusSeeOther, "/web/issuers", "type", "builtin", "name", name)
	id := s.idIn(w)
	return "/web/issuers/" + id, id
}

// casOf returns the CAs of an issuer as the pages see them, oldest first.
func (s *site) casOf(issuer string) []authority {
	s.Helper()
	var out []authority
	s.must(json.Unmarshal([]byte(s.api("/issuers/"+issuer+"/authorities")), &out))
	return out
}

func (s *site) status(path string) int {
	return s.send(httptest.NewRequest(http.MethodGet, path, nil)).Code
}

func TestCA_homeSetup(t *testing.T) {
	s := newSite(t)
	s.contains(s.get("/web/issuers/new"), `href="/web/issuers/new?type=builtin"`)
	s.contains(s.get("/web/issuers/new?type=builtin"), `name="config.crl_base_url"`, "such as home-ca")
	s.contains(s.get("/web/issuers/new?type=vault_pki"), "such as vault-servers")
	page, id := s.builtin("home")
	s.contains(s.get(page), "has no CA yet", page+"/authorities/new")
	s.lacks(s.get(page), "trust-bundle")
	add := page + "/authorities"
	s.contains(s.get(add+"/new"), "?method=generate", "?method=csr", "?method=import")
	s.contains(s.get(add+"/new?method=generate"), `name="permitted_dns_names"`, `name="activate" checked`)

	s.contains(s.post(http.StatusBadRequest, add, "method", "generate", "common_name", "Home CA", "years", "lots").Body.String(),
		"Enter a number of years", `value="Home CA"`, `value="lots"`)
	s.post(http.StatusSeeOther, add, "method", "generate", "common_name", "Home CA", "permitted_dns_names", "home.test", "activate", "on")
	cas := s.casOf(id)
	if len(cas) != 1 || cas[0].State != "active" || cas[0].Root == nil || !cas[0].Root.HasKey {
		t.Fatalf("%+v", cas)
	}
	one := add + "/" + cas[0].ID + "/"
	s.contains(s.get(page), "Home CA", "Active", "signs new certificates", "home.test", page+"/trust-bundle", "https://certs.test/crl/",
		one+"export-root-key", one+"delete-root-key", one+"revoke", one+"delete", "its key is still here")
	w := s.send(httptest.NewRequest(http.MethodGet, page+"/trust-bundle", nil))
	if w.Header().Get("Content-Disposition") != `attachment; filename="home-trust.pem"` || strings.Count(w.Body.String(), "BEGIN CERTIFICATE") != 1 {
		t.Errorf("%v %s", w.Header(), w.Body)
	}

	// Deleting the root's key before it was exported needs a second tick.
	s.contains(s.get(one+"delete-root-key"), `name="confirm"`, `name="force"`, "never exported")
	s.contains(s.post(http.StatusBadRequest, one+"delete-root-key", "confirm", "yes").Body.String(), "Tick both boxes")

	// The export: once, with a password.
	s.contains(s.get(one+"export-root-key"), "only once", `name="password_again"`, `maxlength="128"`)
	for want, fields := range map[string][]string{
		"Tick the box": {"password", pfxPassword, "password_again", pfxPassword},
		"not the same": {"confirm", "yes", "password", pfxPassword, "password_again", "other password here"},
		"12 to 128":    {"confirm", "yes", "password", "short", "password_again", "short"},
	} {
		body := s.post(http.StatusBadRequest, one+"export-root-key", fields...).Body.String()
		s.contains(body, want)
		s.lacks(body, pfxPassword)
	}
	w = s.post(http.StatusOK, one+"export-root-key", "confirm", "yes", "password", pfxPassword, "password_again", pfxPassword)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Disposition") != `attachment; filename="home-root.p12"` {
		t.Errorf("%v", w.Header())
	}
	if key, cert, err := pkcs12.Decode(w.Body.Bytes(), pfxPassword); err != nil || key == nil || cert == nil || !cert.IsCA {
		t.Errorf("%v", err)
	}
	s.contains(s.post(http.StatusConflict, one+"export-root-key", "confirm", "yes", "password", pfxPassword, "password_again", pfxPassword).Body.String(), "only once")
	s.lacks(s.get(page), one+"export-root-key")
	s.lacks(s.get(one+"delete-root-key"), `name="force"`)

	// A second CA below the same root, which then takes over.
	s.contains(s.get(add+"/new?method=generate"), `name="same_root_as"`, "The root of Home CA")
	s.lacks(s.get(add+"/new?method=generate"), `name="activate" checked`)
	s.post(http.StatusSeeOther, add, "method", "generate", "common_name", "Home CA 2", "same_root_as", cas[0].ID)
	second := add + "/" + s.casOf(id)[1].ID + "/"
	s.contains(s.get(page), "Ready, not signing yet", second+"activate")
	s.contains(s.get(second+"activate"), "Home CA is retired")
	s.contains(s.post(http.StatusBadRequest, second+"activate").Body.String(), "Tick the box")
	s.post(http.StatusSeeOther, second+"activate", "confirm", "yes")
	s.contains(s.get(page+"?done=activated"), "Activated.", "Retired")
	if s.status(second+"activate") != http.StatusConflict {
		t.Error("an active CA can be activated")
	}

	s.post(http.StatusSeeOther, second+"delete-root-key", "confirm", "yes")
	s.contains(s.get(page), "deleted here")
	s.lacks(s.get(page), "delete-root-key")

	// The active one is of use, so deleting it takes the second box.
	s.contains(s.get(second+"delete"), `name="force"`, "this CA is active")
	s.contains(s.post(http.StatusBadRequest, second+"delete", "confirm", "yes").Body.String(), "Tick both boxes")
	s.contains(s.post(http.StatusConflict, page+"/delete").Body.String(), "still in use")

	s.contains(s.get(second+"revoke"), "cannot be undone", "root&#39;s key is not here", `name="reason"`)
	s.contains(s.post(http.StatusBadRequest, second+"revoke", "confirm", "yes").Body.String(), "Reason must be")
	s.post(http.StatusSeeOther, second+"revoke", "confirm", "yes", "reason", "key_compromise")
	s.contains(s.get(page), "Revoked", "The private key was stolen")
	s.post(http.StatusSeeOther, second+"delete", "confirm", "yes", "force", "yes")
	if got := s.casOf(id); len(got) != 1 {
		t.Errorf("%+v", got)
	}
	s.contains(s.get("/web/audit"), "ca.root_key_export", "ca.revoke")
}

// signCA signs a certificate for a CA with the key.
func signCA(t *testing.T, name string, pathLen int, pub any, parent *x509.Certificate, key *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(3, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newKey(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestCA_offlineRootAndImport(t *testing.T) {
	s := newSite(t)
	page, id := s.builtin("work")
	add := page + "/authorities"
	rootKey, _ := newKey(t)
	root, rootPEM := signCA(t, "Offline Root", 1, rootKey.Public(), nil, rootKey)

	s.post(http.StatusSeeOther, add, "method", "csr", "common_name", "Work CA", "country", "de")
	ca := s.casOf(id)[0]
	one := add + "/" + ca.ID + "/"
	s.contains(s.get(page), "Work CA", "Waiting for its certificate", one+"csr", one+"certificate", "never sees its key")
	s.lacks(s.get(page), one+"activate", one+"revoke", "trust-bundle")
	w := s.send(httptest.NewRequest(http.MethodGet, one+"csr", nil))
	if w.Header().Get("Content-Disposition") != `attachment; filename="work-ca.csr"` {
		t.Errorf("%v", w.Header())
	}
	csr, err := chcrypto.ParseCSR(w.Body.Bytes())
	s.must(err)
	s.contains(s.get(one+"certificate"), "BEGIN CERTIFICATE REQUEST", `name="certificate_pem_file"`)
	_, signed := signCA(t, "Work CA", 0, csr.PublicKey, root, rootKey)
	s.contains(s.post(http.StatusBadRequest, one+"certificate", "certificate_pem", "nonsense").Body.String(), `role="alert"`, "nonsense")
	s.upload(http.StatusSeeOther, one+"certificate", map[string][]byte{}, "certificate_pem", string(signed)+string(rootPEM))
	s.contains(s.get(page), "Ready, not signing yet", "Kept elsewhere")
	if s.status(one+"certificate") != http.StatusConflict {
		t.Error("a second certificate can be uploaded")
	}
	s.post(http.StatusSeeOther, one+"activate", "confirm", "yes")

	key, keyPEM := newKey(t)
	_, issuing := signCA(t, "Imported CA", 0, key.Public(), root, rootKey)
	bad := s.post(http.StatusBadRequest, add, "method", "import", "certificate_pem", string(rootPEM), "private_key_pem", string(keyPEM)).Body.String()
	s.contains(bad, `role="alert"`, "BEGIN CERTIFICATE")
	s.lacks(bad, "PRIVATE KEY", strings.Split(string(keyPEM), "\n")[1])
	s.post(http.StatusSeeOther, add, "method", "import", "certificate_pem", string(issuing)+string(rootPEM), "private_key_pem", string(keyPEM))
	if got := s.casOf(id); len(got) != 2 || got[1].State != "ready" {
		t.Errorf("%+v", got)
	}
	s.lacks(s.get(page), "PRIVATE KEY")
}

// sign has the issuer's CA sign a certificate, and stores it as a version with its key.
func (s *site) sign(issuer, cert string, name string) string {
	s.Helper()
	i, err := s.data.GetIssuer(s.Context(), uuid.MustParse(issuer))
	s.must(err)
	signer, err := s.cas.Signer(s.Context(), s.data, i)
	s.must(err)
	key, pemKey := newKey(s.TB)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	s.must(err)
	signed, err := signer.Sign(s.Context(), port.SignRequest{
		CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), CertificateID: uuid.MustParse(cert), Names: []string{name}, Usage: domain.UsageServer,
	})
	s.must(err)
	b, _ := pem.Decode(signed.CertificatePEM)
	leaf, err := x509.ParseCertificate(b.Bytes)
	s.must(err)
	v := &domain.CertificateVersion{
		CertificateID: uuid.MustParse(cert), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: signed.CertificatePEM, ChainPEM: signed.ChainPEM,
		PrivateKeyPEM: pemKey, ProviderKind: domain.ProviderKindInternal, Reopen: true,
	}
	s.must(s.data.InsertCertificateVersion(s.Context(), v))
	return v.ID.String()
}

func TestCertificate_signAndRevoke(t *testing.T) {
	s := newSite(t)
	page, issuer := s.builtin("home")
	s.post(http.StatusSeeOther, page+"/authorities", "method", "generate", "common_name", "Home CA", "activate", "on")
	cert := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "printer", "domains", "printer.home.test", "source", "issuer:"+issuer))
	path := "/web/certificates/" + cert
	s.contains(s.get(path), path+"/sign-csr")
	s.contains(s.get(path+"/sign-csr"), `name="csr"`, `name="csr_file"`, "cannot renew")
	s.contains(s.post(http.StatusBadRequest, path+"/sign-csr", "csr", "nonsense").Body.String(), `role="alert"`, "nonsense")

	key, _ := newKey(t)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	s.must(err)
	request := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	w := s.upload(http.StatusSeeOther, path+"/sign-csr", map[string][]byte{}, "csr", string(request))
	s.contains(w.Header().Get("Location"), "done=signed")
	signed := s.get(path)
	s.contains(signed, "Home CA", "it was signed for a CSR", "Revoke this version")
	s.lacks(signed, "Private key</a>")

	withKey := s.sign(issuer, cert, "printer.home.test")
	revoke := path + "/versions/" + withKey + "/revoke"
	s.contains(s.get(revoke), `name="replace"`, `name="reason"`, `name="confirm"`, "cannot be undone")
	s.contains(s.post(http.StatusBadRequest, revoke, "reason", "superseded").Body.String(), "Tick the box")
	s.contains(s.post(http.StatusBadRequest, revoke, "confirm", "yes").Body.String(), "Reason must be")
	s.post(http.StatusSeeOther, revoke, "confirm", "yes", "reason", "key_compromise", "replace", "on")
	after := s.get(path + "?done=revoked-replacing")
	s.contains(after, "A new certificate is being requested", "This version is revoked", "The private key was stolen", "Certificate with chain")
	s.lacks(after, revoke)
	s.contains(s.get(revoke), "This version is revoked already", `name="reason" value="key_compromise"`)

	// Without a replacement the certificate is revoked as a whole.
	second := s.sign(issuer, cert, "printer.home.test")
	s.post(http.StatusSeeOther, path+"/versions/"+second+"/revoke", "confirm", "yes", "reason", "cessation_of_operation")
	s.contains(s.get(path), "The current version was revoked", "It was revoked, so it is not renewed", "It is not used any more")
	overview := s.get("/")
	s.contains(overview, "Revoked")

	// An older version that was revoked shows in the history only.
	s.sign(issuer, cert, "printer.home.test")
	current := s.get(path)
	s.lacks(current, "This version is revoked")
	s.contains(current, "Revoked")

	// Not for certificates from elsewhere.
	other := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "manual", "domains", "a.test", "source", "manual"))
	if s.status("/web/certificates/"+other+"/sign-csr") != http.StatusConflict {
		t.Error("a manual certificate has a CSR page")
	}
}

func TestCA_pages(t *testing.T) {
	s := newSite(t)
	s.fill()
	page, issuer := s.builtin("home")
	add := page + "/authorities"
	s.post(http.StatusSeeOther, add, "method", "generate", "common_name", "Home CA", "activate", "on")
	s.post(http.StatusSeeOther, add, "method", "generate", "common_name", "Next CA")
	s.post(http.StatusSeeOther, add, "method", "csr", "common_name", "Pending CA")
	cas := s.casOf(issuer)
	cert := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "printer", "domains", "printer.home.test", "source", "issuer:"+issuer))
	version := s.sign(issuer, cert, "printer.home.test")
	gets := []string{
		page, add + "/new", add + "/new?method=generate", add + "/new?method=csr", add + "/new?method=import",
		add + "/" + cas[0].ID + "/export-root-key", add + "/" + cas[0].ID + "/delete-root-key", add + "/" + cas[0].ID + "/revoke",
		add + "/" + cas[0].ID + "/delete", add + "/" + cas[1].ID + "/activate", add + "/" + cas[2].ID + "/certificate",
		"/web/certificates/" + cert, "/web/certificates/" + cert + "/sign-csr", "/web/certificates/" + cert + "/versions/" + version + "/revoke",
	}
	inline := regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|javascript:|hx-on|hx-vals|hx-headers`)
	for _, path := range gets {
		body := s.get(path)
		if m := inline.FindString(body); m != "" {
			t.Errorf("%s has inline code: %s", path, m)
		}
		s.lacks(body, "PRIVATE KEY")
	}

	// A viewer sees the CAs, and can do nothing with them.
	s.as(domain.RoleViewer)
	view := s.get(page)
	s.contains(view, "Home CA", "trust-bundle")
	s.lacks(view, "Add a CA", "/activate", "/revoke", "/delete", "export-root-key")

	downloads := []string{page + "/trust-bundle", add + "/" + cas[2].ID + "/csr"}
	other := &domain.Tenant{Name: "other"}
	s.must(s.st.CreateTenant(t.Context(), other))
	s.as(domain.RoleAdmin)
	s.who.TenantID = other.ID
	for _, path := range append(gets, downloads...) {
		if strings.Contains(path, "/new") && !strings.Contains(path, "method") {
			continue
		}
		if code := s.status(path); code != http.StatusNotFound {
			t.Errorf("%s from another tenant: %d", path, code)
		}
		if !strings.Contains(path, "?") && !strings.HasSuffix(path, "/csr") && !strings.HasSuffix(path, "/trust-bundle") {
			s.post(http.StatusNotFound, path, "confirm", "yes", "force", "yes", "reason", "superseded", "password", pfxPassword, "password_again", pfxPassword)
		}
	}
	s.post(http.StatusNotFound, add, "method", "generate", "common_name", "x")
	s.as(domain.RoleAdmin)
	for _, path := range append(gets, downloads...) {
		w := s.with(nil, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s without a login: %d", path, w.Code)
		}
		r := formRequest(path, url.Values{"confirm": {"yes"}})
		r.Header.Set("Origin", "https://evil.test")
		if w := s.with(nil, r); w.Code != http.StatusForbidden && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s from another site: %d", path, w.Code)
		}
	}
}

func TestCA_revokedAndReissued(t *testing.T) {
	s := newSite(t)
	page, issuer := s.builtin("home")
	add := page + "/authorities"
	s.post(http.StatusSeeOther, add, "method", "generate", "common_name", "Home CA", "activate", "on")
	s.contains(s.post(http.StatusConflict, add, "method", "generate", "common_name", "Home CA").Body.String(),
		"Another CA has the same subject", "the name of the CA")
	cert := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "printer", "domains", "printer.home.test", "source", "issuer:"+issuer))
	path := "/web/certificates/" + cert
	first, second := s.sign(issuer, cert, "printer.home.test"), s.sign(issuer, cert, "printer.home.test")

	// The older one stays valid, and the page says so.
	w := s.post(http.StatusSeeOther, path+"/versions/"+second+"/revoke", "confirm", "yes", "reason", "superseded")
	after := s.get(w.Header().Get("Location"))
	s.contains(after, "Programs still accept other versions", "Revoke version 1", path+"/versions/"+first+"/revoke",
		"do not install these files", `href="`+path+`/issue"`, "Issue again")
	s.lacks(after, "Renew now")
	s.contains(s.get(path+"/sign-csr"), "Signing a request reopens it")
	s.contains(s.get(path+"/issue"), "reopens the certificate", `name="confirm"`)
	s.contains(s.post(http.StatusBadRequest, path+"/issue").Body.String(), "Tick the box")
	s.post(http.StatusSeeOther, path+"/issue", "confirm", "yes")

	ca := s.casOf(issuer)[0]
	s.contains(s.get(add+"/"+ca.ID+"/revoke"), "unless another CA of this issuer has the same root", "With a shared root")
	s.post(http.StatusSeeOther, add+"/"+ca.ID+"/revoke", "confirm", "yes", "reason", "key_compromise")
	view := s.get(page)
	s.contains(view, "There is no CA left to trust")
	s.lacks(view, page+"/trust-bundle")
	s.contains(s.send(httptest.NewRequest(http.MethodGet, page+"/trust-bundle", nil)).Body.String(), "There is no CA left to trust")
}

func TestCA_deleteImported(t *testing.T) {
	s := newSite(t)
	page, issuer := s.builtin("work")
	rootKey, _ := newKey(t)
	root, rootPEM := signCA(t, "Old Root", 1, rootKey.Public(), nil, rootKey)
	key, keyPEM := newKey(t)
	_, issuing := signCA(t, "Old CA", 0, key.Public(), root, rootKey)
	s.post(http.StatusSeeOther, page+"/authorities", "method", "import", "certificate_pem", string(issuing)+string(rootPEM), "private_key_pem", string(keyPEM))
	remove := page + "/authorities/" + s.casOf(issuer)[0].ID + "/delete"

	// Only the API knows that it was imported.
	s.lacks(s.get(remove), `name="force"`)
	s.contains(s.post(http.StatusConflict, remove, "confirm", "yes").Body.String(), "was imported", `name="force"`)
	s.post(http.StatusSeeOther, remove, "confirm", "yes", "force", "yes")
}

func TestRevoke_otherCertificates(t *testing.T) {
	s := newSite(t)
	page, issuer := s.builtin("home")
	s.post(http.StatusSeeOther, page+"/authorities", "method", "generate", "common_name", "Home CA", "activate", "on")
	add := func(name string) string {
		return s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", name, "domains", name+".home.test", "source", "issuer:"+issuer))
	}
	printer, scanner := add("printer"), add("scanner")
	old := s.sign(issuer, printer, "printer.home.test")
	current := s.sign(issuer, printer, "printer.home.test")
	// The scanner was given the printer's current key.
	versions, err := s.data.ListVersions(t.Context(), uuid.MustParse(printer))
	s.must(err)
	shared := versions[0]
	shared.ID, shared.CertificateID, shared.Reopen = uuid.Nil, uuid.MustParse(scanner), true
	s.must(s.data.InsertCertificateVersion(t.Context(), &shared))

	path := "/web/certificates/" + printer
	s.post(http.StatusSeeOther, path+"/versions/"+old+"/revoke", "confirm", "yes", "reason", "superseded")
	s.contains(s.get(path), "Was its key stolen?")
	body := s.post(http.StatusOK, path+"/versions/"+current+"/revoke", "confirm", "yes", "reason", "key_compromise").Body.String()
	s.contains(body, "because of the same key", `href="/web/certificates/`+scanner+`"`, "scanner", "Revoked: version")
	s.contains(s.get("/web/certificates/"+scanner), "This version is revoked")
}

func TestRevoke_notConfirmed(t *testing.T) {
	s := newSite(t)
	vault := s.vaultIssuer("vault")
	cert := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "api", "domains", "a.test", "source", "issuer:"+vault))
	leaf, issuer := certtest.Server(t, certtest.CA(t, nil, "Vault CA"), "a.test"), uuid.MustParse(vault)
	v := &domain.CertificateVersion{
		CertificateID: uuid.MustParse(cert), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(), PrivateKeyPEM: leaf.KeyPEM(t),
		ProviderKind: domain.ProviderKindInternal, IssuerID: &issuer,
	}
	s.must(s.data.InsertCertificateVersion(t.Context(), v))
	path := "/web/certificates/" + cert
	revoke := path + "/versions/" + v.ID.String() + "/revoke"
	body := s.post(http.StatusServiceUnavailable, revoke, "confirm", "yes", "reason", "superseded").Body.String()
	s.contains(body, "The revocation is not finished", "Vault cannot be reached", "programs still accept", "retried automatically", "nothing will be by itself",
		revoke+"?reason=superseded")
	s.lacks(body, "connection refused", vaultToken, "still_valid")
	after := s.get(path)
	s.contains(after, "Revocation not finished", "Revocation not confirmed", "retried automatically", "Repeat the revocation", "do not install these files")
	s.lacks(after, "This version is revoked", "Revoke this version")
	s.contains(s.get(revoke+"?reason=superseded"), "retried automatically", `value="superseded" selected`)
	s.contains(s.get("/"), "Revocation not finished", "programs still accept a version")
	s.contains(s.get("/?state=unconfirmed"), path)

	// It can be repeated after the certificate got another issuer, unless the old one was deleted.
	s.save(http.StatusSeeOther, path, "name", "api", "domains", "a.test", "source", "issuer:"+s.vaultIssuer("other"))
	s.contains(s.get(path), "Repeat the revocation")
	remove := "/web/issuers/" + vault + "/delete"
	s.lacks(s.get(remove), `name="force"`)
	body = s.post(http.StatusConflict, remove).Body.String()
	s.contains(body, `name="force"`, "could not be revoked here any more: 1", "not confirmed yet: 1")
	s.lacks(body, "?force=true")
	s.must(s.data.MarkVersionRevoked(t.Context(), v.Fingerprint, domain.RevokedSuperseded, time.Now()))
	s.lacks(s.get("/"), "programs still accept a version")
	next := certtest.Server(t, nil, "a.test")
	s.must(s.data.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
		CertificateID: v.CertificateID, NotAfter: next.NotAfter, LeafPEM: next.PEM(), ProviderKind: domain.ProviderKindInternal, IssuerID: &issuer, Reopen: true,
	}))
	s.post(http.StatusSeeOther, remove, "force", "yes")
}
