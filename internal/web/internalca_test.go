package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// vaultIssuer creates a Vault PKI issuer through the form and returns its ID.
func (s *site) vaultIssuer(name string) string {
	s.Helper()
	s.post(http.StatusSeeOther, "/web/issuers", "type", "vault_pki", "name", name, "config.address", "https://vault.test", "config.mount", "pki_int",
		"config.role", "clients", "config.auth.method", "token", "secret", vaultToken)
	list, err := s.data.ListIssuers(s.Context())
	s.must(err)
	for _, i := range list {
		if i.Name == name {
			return i.ID.String()
		}
	}
	s.Fatalf("there is no issuer %s", name)
	return ""
}

func TestIssuer_vaultPKI(t *testing.T) {
	s := newSite(t)
	s.contains(s.get("/web/issuers/new"), `href="/web/issuers/new?type=acme"`, `href="/web/issuers/new?type=vault_pki"`)
	s.contains(s.get("/web/issuers/new?type=vault_pki"), `name="type" value="vault_pki"`, `name="config.role"`, `name="config.address"`,
		`name="config.namespace"`, `name="config.ca_pem"`, `value="pki"`, `type="password" name="secret"`)
	s.lacks(s.get("/web/issuers/new?type=vault_pki"), "directory_url")
	s.lacks(s.get("/web/issuers/new?type=acme"), "config.role")
	s.contains(s.post(http.StatusBadRequest, "/web/issuers", "name", "x").Body.String(), "Choose the type")

	refused := s.post(http.StatusBadRequest, "/web/issuers", "type", "vault_pki", "name", "v", "config.address", "https://vault.test",
		"config.role", "no/role", "config.auth.method", "token", "secret", "typed-secret").Body.String()
	s.contains(refused, "no/role", "Enter the secret again", `name="type" value="vault_pki"`)
	s.lacks(refused, "typed-secret")

	id := s.vaultIssuer("vault-clients")
	path := "/web/issuers/" + id
	issuer := func() *domain.Issuer {
		i, err := s.data.GetIssuer(t.Context(), uuid.MustParse(id))
		s.must(err)
		return i
	}
	if c, err := issuer().VaultPKIConfig(); err != nil || c.Mount != "pki_int" || c.Role != "clients" || issuer().Secrets[domain.SecretVaultToken] != vaultToken {
		t.Fatalf("%+v %v", c, err)
	}
	page := s.get(path)
	s.contains(page, "Type: <strong>Vault PKI</strong>", `value="clients"`, "never shown")
	s.lacks(page, vaultToken)
	s.contains(s.get("/web/issuers"), "Vault PKI", "https://vault.test")

	// An empty secret keeps the stored one, unless it would go to another place.
	same := []string{"name", "vault-clients", "config.address", "https://vault.test", "config.mount", "pki_int", "config.role", "servers",
		"config.auth.method", "token"}
	s.save(http.StatusSeeOther, path, same...)
	if len(issuer().Secrets) != 1 {
		t.Error("the secret was lost")
	}
	s.contains(s.save(http.StatusBadRequest, path, "name", "vault-clients", "config.address", "https://other.test", "config.mount", "pki_int",
		"config.role", "servers", "config.auth.method", "token").Body.String(), `role="alert"`, "https://other.test")
	s.save(http.StatusSeeOther, path, "name", "vault-clients", "config.address", "https://vault.test", "config.mount", "pki_int",
		"config.role", "servers", "config.auth.method", "approle", "config.auth.role_id", "role", "secret", "new-secret")
	if got := issuer().Secrets; got[domain.SecretVaultSecretID] != "new-secret" || got[domain.SecretVaultToken] != "" {
		t.Errorf("secrets: %d", len(got))
	}
}

func TestCertificate_fromOwnCA(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	vault := s.vaultIssuer("vault-clients")
	s.contains(s.get("/web/certificates/new"), `<optgroup label="Your own CAs"><option data-internal value="issuer:`+vault+`"`,
		`<optgroup label="Your issuers"><option value="issuer:`+f.issuer+`"`, "Your own CAs need no proof", `class="proof"`)

	// The form sends a proof even when it hides the choice.
	fields := []string{"name", "monitor", "domains", "icinga.checks.internal", "source", "issuer:" + vault, "challenge_type", "dns-01", "issue", "on"}
	w := s.post(http.StatusSeeOther, "/web/certificates", fields...)
	s.contains(w.Header().Get("Location"), "done=created-queued")
	id := s.idIn(w)
	if c := s.cert(id); c.ProviderKind != domain.ProviderKindInternal || c.ChallengeType != "" || c.ACMEProvider != "" {
		t.Fatalf("%+v", c)
	}
	path := "/web/certificates/" + id
	page := s.get(path)
	s.contains(page, "Renew", "vault-clients")
	s.lacks(page, "Proof of ownership", "Upload new version")

	// To an ACME CA and back.
	s.save(http.StatusSeeOther, path, "name", "monitor", "domains", "icinga.a.test", "source", "issuer:"+f.issuer, "challenge_type", "http-01")
	if c := s.cert(id); c.ProviderKind != domain.ProviderKindACME || c.ChallengeType != domain.ChallengeHTTP01 {
		t.Fatalf("%+v", c)
	}
	s.contains(s.get(path), "Proof of ownership")
	s.save(http.StatusSeeOther, path, "name", "monitor", "domains", "icinga.a.test", "source", "issuer:"+vault, "challenge_type", "http-01")
	if c := s.cert(id); c.ProviderKind != domain.ProviderKindInternal || c.ChallengeType != "" {
		t.Fatalf("%+v", c)
	}
}

func TestDownload_withKey(t *testing.T) {
	s := newSite(t)
	f := s.fill()
	base := "/web/certificates/" + f.cert + "/versions/" + f.version
	s.contains(s.get("/web/certificates/"+f.cert), base+"/pfx", base+"/bundle")
	s.contains(s.get(base+"/pfx"), `name="password"`, `name="password_again"`, `value="legacy"`, "weak", `name="confirm"`)
	s.contains(s.get(base+"/bundle"), "unencrypted", `name="confirm"`)

	ok := []string{"confirm", "yes", "password", pfxPassword, "password_again", pfxPassword, "format", "modern"}
	for want, fields := range map[string][]string{
		"Tick the box":                 {"password", pfxPassword, "password_again", pfxPassword},
		"not the same":                 {"confirm", "yes", "password", pfxPassword, "password_again", pfxPassword + "x"},
		"Password must have 12 to 256": {"confirm", "yes", "password", "short", "password_again", "short"},
		"Format must be":               {"confirm", "yes", "password", pfxPassword, "password_again", pfxPassword, "format", "none"},
	} {
		page := s.post(http.StatusBadRequest, base+"/pfx", fields...).Body.String()
		s.contains(page, want)
		s.lacks(page, pfxPassword, `value="short"`)
	}
	s.contains(s.post(http.StatusBadRequest, base+"/bundle").Body.String(), "Tick the box")
	s.lacks(s.get("/web/audit"), "private_key.read", "key.read")

	for _, format := range []string{"modern", "legacy"} {
		ok[len(ok)-1] = format
		w := s.post(http.StatusOK, base+"/pfx", ok...)
		if w.Header().Get("Content-Type") != "application/x-pkcs12" || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Content-Disposition") != `attachment; filename="site-1.pfx"` {
			t.Errorf("%s: %v", format, w.Header())
		}
		if key, leaf, chain, err := pkcs12.DecodeChain(w.Body.Bytes(), pfxPassword); err != nil || key == nil || leaf == nil || len(chain) != 1 {
			t.Errorf("%s: %v", format, err)
		}
	}
	w := s.post(http.StatusOK, base+"/bundle", "confirm", "yes")
	if w.Header().Get("Content-Disposition") != `attachment; filename="site-1-bundle.pem"` || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Count(w.Body.String(), "BEGIN CERTIFICATE") != 2 || !strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Errorf("%v", w.Header())
	}
	log := s.get("/web/audit")
	s.contains(log, "pfx-modern", "pfx-legacy", "pem", "alice")
	s.lacks(log, pfxPassword)

	// Without a stored key there is nothing to download.
	leaf := certtest.Server(t, certtest.CA(t, nil, "Test CA"), "a.test")
	v := &domain.CertificateVersion{CertificateID: uuid.MustParse(f.cert), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM()}
	s.must(s.data.InsertCertificateVersion(t.Context(), v))
	for _, part := range []string{"/pfx", "/bundle"} {
		r := httptest.NewRequest(http.MethodGet, "/web/certificates/"+f.cert+"/versions/"+v.ID.String()+part, nil)
		if w := s.send(r); w.Code != http.StatusNotFound {
			t.Errorf("%s without a key: %d", part, w.Code)
		}
	}
}

func TestRenewedButNotCollected(t *testing.T) {
	s := newSite(t)
	id := s.idIn(s.post(http.StatusSeeOther, "/web/certificates", "name", "monitor", "domains", "a.test", "source", "issuer:"+s.vaultIssuer("v")))
	ca := certtest.CA(t, nil, "Test CA")
	add := func() string {
		leaf := certtest.Server(t, ca, "a.test", certtest.Valid(-1, 20))
		v := &domain.CertificateVersion{
			CertificateID: uuid.MustParse(id), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, LeafPEM: leaf.PEM(), PrivateKeyPEM: leaf.KeyPEM(t),
		}
		s.must(s.data.InsertCertificateVersion(t.Context(), v))
		return v.ID.String()
	}
	path := "/web/certificates/" + id
	first := add()
	s.contains(s.get(path), "Nobody has downloaded its key yet")
	s.lacks(s.get(path), "Nobody has collected")
	s.post(http.StatusOK, path+"/versions/"+first+"/private-key", "confirm", "yes")
	s.lacks(s.get(path), "Nobody has downloaded its key yet", "Nobody has collected")

	second := add()
	warned := []string{"Nobody has collected", "The old one, which is probably still in use, works until "}
	s.contains(s.get(path), warned...)
	overview := s.get("/")
	s.contains(overview, "Needs attention", "Renewed, but not collected", "Not collected")
	s.contains(overview, warned...)
	s.contains(s.get("/?state=uncollected"), "monitor")

	s.post(http.StatusOK, path+"/versions/"+second+"/bundle", "confirm", "yes")
	s.lacks(s.get(path), "Nobody has collected")
	s.lacks(s.get("/"), "Renewed, but not collected")
}
