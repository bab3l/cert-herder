package app

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/crypto"
	"github.com/cert-herder/cert-herder/internal/domain"
)

type caApp struct {
	*composed
	admin, issuer, authority string
}

func newCAApp(t *testing.T) *caApp {
	f := &caApp{composed: newComposed(t, nil, map[string]string{"CERT_HERDER_PUBLIC_URL": "https://ch.test"})}
	f.admin = f.key(domain.DefaultTenant)
	f.issuer = f.post("/issuers", `{"name":"ca","type":"builtin","config":{}}`)["id"].(string)
	f.authority = f.post("/issuers/"+f.issuer+"/authorities", `{"method":"generate","subject":{"common_name":"Test"},"activate":true}`)["id"].(string)
	return f
}

func (f *caApp) post(path, body string) map[string]any {
	f.Helper()
	return f.do(f.admin, "POST", path, body, http.StatusCreated)
}

func (f *caApp) get(path string) map[string]any {
	f.Helper()
	return f.do(f.admin, "GET", path, "", http.StatusOK)
}

// waitFor waits until the certificate has a newer version than the given one and its job has ended, and returns
// the version.
func (f *caApp) waitFor(cert, after string) *domain.CertificateVersion {
	f.Helper()
	for range 200 {
		v, err := f.st.Tenant(domain.DefaultTenant).GetLatestVersion(f.Context(), uuid.MustParse(cert))
		if err != nil {
			f.Fatal(err)
		}
		jobs, err := f.st.Tenant(domain.DefaultTenant).ListJobs(f.Context(), uuid.MustParse(cert))
		if err != nil {
			f.Fatal(err)
		}
		running := slices.ContainsFunc(jobs, func(j domain.Job) bool { return j.State == domain.JobRunning })
		if v != nil && v.ID.String() != after && !running {
			return v
		}
		time.Sleep(25 * time.Millisecond)
	}
	f.Fatalf("no new version: %s", f.logs)
	return nil
}

func (f *caApp) revoked(v *domain.CertificateVersion) bool {
	f.Helper()
	leaf := parseLeaf(f.T, v.LeafPEM)
	url := leaf.CRLDistributionPoints[0]
	req := httptest.NewRequest("GET", strings.TrimPrefix(url, "https://ch.test"), nil)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	crl, err := x509.ParseRevocationList(w.Body.Bytes())
	if err != nil || w.Header().Get("Content-Type") != "application/pkix-crl" {
		f.Fatalf("%s: %d %v %v", url, w.Code, w.Header(), err)
	}
	return slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(leaf.SerialNumber) == 0 })
}

func parseLeaf(t *testing.T, leafPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(leafPEM)
	if b == nil {
		t.Fatalf("not PEM: %q", leafPEM)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The whole service issues, revokes, replaces and rotates with its own CA.
func TestCompose_builtinCA(t *testing.T) {
	f := newCAApp(t)
	st := f.st.Tenant(domain.DefaultTenant)
	profile := f.post("/profiles", `{"name":"p","usage":"client","key_type":"ec256","lifetime_seconds":604800,"reuse_key":true,"name_patterns":["**"]}`)["id"].(string)
	cert := f.post("/certificates", `{"name":"c","domains":["c.test"],"issuer_id":"`+f.issuer+`","profile_id":"`+profile+`"}`)["id"].(string)
	f.do(f.admin, "POST", "/certificates/"+cert+"/issue", "", http.StatusAccepted)
	first := f.waitFor(cert, "")
	leaf := parseLeaf(t, first.LeafPEM)
	if leaf.Subject.String() != "CN=c.test" || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || time.Until(leaf.NotAfter) > 7*24*time.Hour || !first.HasPrivateKey {
		t.Errorf("%s %v %s", leaf.Subject, leaf.ExtKeyUsage, leaf.NotAfter)
	}
	if f.revoked(first) {
		t.Error("revoked already")
	}

	// Renewed with the same key, as the profile says, until that is known to others.
	f.do(f.admin, "POST", "/certificates/"+cert+"/renew", "", http.StatusAccepted)
	second := f.waitFor(cert, first.ID.String())
	if !crypto.SameCertificateKey(first.LeafPEM, second.LeafPEM) {
		t.Error("the profile's reuse_key was ignored")
	}
	f.do(f.admin, "POST", "/certificates/"+cert+"/versions/"+first.ID.String()+"/revoke", `{"reason":"superseded","replace":true}`, http.StatusBadRequest)
	f.do(f.admin, "POST", "/certificates/"+cert+"/versions/current/revoke", `{"reason":"because"}`, http.StatusBadRequest)
	out := f.do(f.admin, "POST", "/certificates/"+cert+"/versions/current/revoke", `{"reason":"key_compromise","replace":true}`, http.StatusAccepted)
	if got := fmt.Sprint(out["revoked"], out["still_valid"]); got != fmt.Sprint([]any{second.ID, first.ID}, []any{}) || out["job"] == nil {
		t.Errorf("the version with the same key was forgotten: %v", out)
	}
	third := f.waitFor(cert, second.ID.String())
	if crypto.SameCertificateKey(second.LeafPEM, third.LeafPEM) || !f.revoked(second) || !f.revoked(first) || f.revoked(third) {
		t.Error("wrong key or CRL after replacing")
	}
	if got := f.get("/certificates/" + cert + "/versions/" + second.ID.String()); got["revoked_at"] == nil || got["revocation_reason"] != "key_compromise" {
		t.Errorf("%v", got)
	}
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/revoke", `{"serial":"`+first.Serial+`","reason":"superseded"}`, http.StatusOK)
	if got := f.get("/certificates/" + cert + "/versions/" + first.ID.String()); got["revoked_at"] == nil || got["revocation_reason"] != "key_compromise" {
		t.Errorf("the first revocation counts: %v", got)
	}
	if got := f.get("/certificates/" + cert)["latest_version"].(map[string]any); got["revoked_at"] != nil || got["revocation_reason"] != nil {
		t.Errorf("%v", got)
	}

	// Rotation.
	next := f.post("/issuers/"+f.issuer+"/authorities", `{"method":"generate","subject":{"common_name":"Next"}}`)["id"].(string)
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/authorities/"+next+"/activate", "", http.StatusOK)
	if out := f.do(f.admin, "POST", "/issuers/"+f.issuer+"/renew-certificates", `{"over_seconds":0}`, http.StatusAccepted); out["renewing"] != 1.0 {
		t.Errorf("%v", out)
	}
	fourth := f.waitFor(cert, third.ID.String())
	if parseLeaf(t, fourth.LeafPEM).Issuer.CommonName != "Next" {
		t.Error("not from the new CA")
	}
	if out := f.do(f.admin, "POST", "/issuers/"+f.issuer+"/renew-certificates", "", http.StatusAccepted); out["renewing"] != 0.0 {
		t.Errorf("%v", out)
	}

	// Without a replacement, the certificate is not renewed any more.
	out = f.do(f.admin, "POST", "/certificates/"+cert+"/versions/current/revoke", `{"reason":"cessation_of_operation"}`, http.StatusOK)
	if got := fmt.Sprint(out["revoked"], out["still_valid"], out["job"]); got != fmt.Sprint([]any{fourth.ID}, []any{third.ID}, nil) {
		t.Errorf("%v", out)
	}
	if got := f.get("/certificates/" + cert); got["status"] != "revoked" || !f.revoked(fourth) {
		t.Errorf("%v", got)
	}
	if list, err := f.st.ListRenewalCandidates(t.Context()); err != nil || len(list) != 0 {
		t.Errorf("%+v %v", list, err)
	}

	// The record outlives the certificate.
	f.do(f.admin, "DELETE", "/certificates/"+cert, "", http.StatusNoContent)
	serial := strings.ToUpper(third.Serial)
	if len(serial)%2 == 1 {
		serial = "0" + serial
	}
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/revoke", `{"serial":"`+serial[:2]+":"+serial[2:]+`","reason":"superseded"}`, http.StatusOK)
	if !f.revoked(third) {
		t.Error("the certificate of a deleted one was not revoked")
	}
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/revoke", `{"serial":"abc","reason":"superseded"}`, http.StatusNotFound)

	// Destroying a CA needs saying so.
	f.do(f.admin, "DELETE", "/issuers/"+f.issuer, "", http.StatusConflict)
	f.do(f.admin, "DELETE", "/issuers/"+f.issuer+"/authorities/"+f.authority, "", http.StatusConflict)
	for _, id := range []string{f.authority, next} {
		key, err := st.GetAuthorityKey(t.Context(), uuid.MustParse(id))
		if err != nil || key == nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(key)
		text := base64.StdEncoding.EncodeToString(b.Bytes)
		if strings.Contains(f.logs.String()+f.seen.String(), text[20:60]) {
			t.Error("a CA key was revealed")
		}
		f.do(f.admin, "DELETE", "/issuers/"+f.issuer+"/authorities/"+id+"?force=true", "", http.StatusNoContent)
	}
	f.do(f.admin, "DELETE", "/issuers/"+f.issuer, "", http.StatusNoContent)

	events, err := f.st.ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range events {
		actions = append(actions, string(e.Action))
	}
	for _, want := range []domain.AuditAction{domain.AuditCACreate, domain.AuditCAActivate, domain.AuditCADelete, domain.AuditCertRevoke} {
		if !slices.Contains(actions, string(want)) {
			t.Errorf("no %s in the audit log", want)
		}
	}
}

func TestCompose_signsCSR(t *testing.T) {
	f := newCAApp(t)
	st := f.st.Tenant(domain.DefaultTenant)
	consumer := f.post("/consumers", `{"name":"device","name_patterns":["*.dev.test"],"issuer_ids":["`+f.issuer+`"]}`)["id"].(string)
	id := uuid.MustParse(consumer)
	key, err := st.CreateCredential(t.Context(), &domain.Credential{Name: "c", Role: domain.RoleConsumer, ConsumerID: &id, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cert := f.post("/certificates", `{"name":"d","domains":["a.dev.test"],"issuer_id":"`+f.issuer+`","consumer_id":"`+consumer+`"}`)["id"].(string)
	csr, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"evil.test"}}, "ec384")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"csr": string(csr)})
	path := "/certificates/" + cert
	got := f.do(key, "POST", path+"/sign-csr", string(body), http.StatusCreated)
	leaf := parseLeaf(t, []byte(got["certificate_pem"].(string)))
	b, _ := pem.Decode(csr)
	request, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{"a.dev.test"}) || leaf.Subject.String() != "CN=a.dev.test" || !crypto.SameKey(leaf.PublicKey, request.PublicKey) || got["has_private_key"] != false {
		t.Errorf("%v %s", leaf.DNSNames, leaf.Subject)
	}
	f.do(key, "POST", path+"/sign-csr", `{"csr":"x"}`, http.StatusBadRequest)

	// Only a new CSR can renew it: it is no candidate, and asking for a renewal says so.
	if list, err := f.st.ListRenewalCandidates(t.Context()); err != nil || len(list) != 0 {
		t.Errorf("%+v %v", list, err)
	}
	expiry, err := f.st.CountByExpiry(t.Context(), time.Now())
	if err != nil || len(expiry) != 1 || expiry[0].Automatic {
		t.Errorf("%+v %v", expiry, err)
	}
	if out := f.do(f.admin, "POST", path+"/renew", "", http.StatusBadRequest); !strings.Contains(out["error"].(map[string]any)["message"].(string), "new CSR") {
		t.Errorf("%v", out)
	}
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded","replace":true}`, http.StatusBadRequest)
	latest := f.waitFor(cert, "")

	// A key that others have is not certified again.
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"key_compromise"}`, http.StatusOK)
	f.do(f.admin, "POST", path+"/sign-csr", string(body), http.StatusBadRequest)
	twin := f.post("/certificates", `{"name":"twin","domains":["b.dev.test"],"issuer_id":"`+f.issuer+`","consumer_id":"`+consumer+`"}`)["id"].(string)
	f.do(key, "POST", "/certificates/"+twin+"/sign-csr", string(body), http.StatusBadRequest)

	// The consumer cannot undo the revocation, but an operator can.
	f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusBadRequest)
	if got := f.get(path); got["status"] != "revoked" {
		t.Errorf("%v", got)
	}
	f.do(f.admin, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)
	f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)
	if got := f.get(path); got["status"] != "issued" || got["key_exposed"] != false {
		t.Errorf("%v", got)
	}

	// Nor can it go on with one that is out of use.
	f.do(f.admin, "PATCH", path, `{"sunset_at":"2020-01-01T00:00:00Z","renewal_enabled":false}`, http.StatusOK)
	f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusBadRequest)
	f.do(f.admin, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)
	f.do(f.admin, "PATCH", path, `{"sunset_at":null,"renewal_enabled":true}`, http.StatusOK)

	// Policies count as for any other certificate.
	f.do(f.admin, "PATCH", "/consumers/"+consumer, `{"name_patterns":["*.other.test"]}`, http.StatusOK)
	f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusBadRequest)

	// A profile sets the least strength of a key.
	profile := f.post("/profiles", `{"name":"strong","usage":"both","key_type":"ec384","name_patterns":["**"]}`)["id"].(string)
	f.do(f.admin, "PATCH", "/consumers/"+consumer, `{"name_patterns":["**"],"profile_ids":["`+profile+`"]}`, http.StatusOK)
	f.do(f.admin, "PATCH", path, `{"profile_id":"`+profile+`"}`, http.StatusOK)
	if out := f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusBadRequest); !strings.Contains(out["error"].(map[string]any)["message"].(string), "weaker than ec384") {
		t.Errorf("%v", out)
	}
	strong, _, err := crypto.GenerateCSR(&domain.Certificate{Domains: []string{"x.test"}}, "ec384")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = json.Marshal(map[string]string{"csr": string(strong)})
	f.do(key, "POST", path+"/sign-csr", string(body), http.StatusCreated)

	// From here on, cert-herder has the key.
	f.do(f.admin, "PATCH", "/consumers/"+consumer, `{"name_patterns":["**"]}`, http.StatusOK)
	before := f.waitFor(cert, latest.ID.String())
	f.do(f.admin, "POST", path+"/issue", "", http.StatusAccepted)
	if v := f.waitFor(cert, before.ID.String()); !v.HasPrivateKey {
		t.Error("no key")
	}

	bundle := func(key string, want int) {
		t.Helper()
		f.do(key, "GET", "/issuers/"+f.issuer+"/trust-bundle", "", want)
	}
	bundle(key, http.StatusOK)
	f.do(f.admin, "PATCH", path, `{"issuer_id":null,"provider_kind":"manual"}`, http.StatusOK)
	f.do(key, "POST", path+"/sign-csr", csrBody(t), http.StatusBadRequest)
	f.do(f.admin, "PATCH", "/consumers/"+consumer, `{"issuer_ids":[]}`, http.StatusOK)
	bundle(key, http.StatusNotFound)
}

// Revoking by serial number has the same effects as revoking a version.
func TestCompose_revokedBySerial(t *testing.T) {
	f := newCAApp(t)
	profile := f.post("/profiles", `{"name":"p","usage":"both","key_type":"ec256","reuse_key":true,"name_patterns":["**"]}`)["id"].(string)
	path := "/certificates/" + f.post("/certificates", `{"name":"c","domains":["c.test"],"issuer_id":"`+f.issuer+`","profile_id":"`+profile+`"}`)["id"].(string)
	cert := strings.TrimPrefix(path, "/certificates/")
	f.do(f.admin, "POST", path+"/issue", "", http.StatusAccepted)
	first := f.waitFor(cert, "")
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/revoke", `{"serial":"`+first.Serial+`","reason":"key_compromise"}`, http.StatusOK)
	if got := f.get(path); got["status"] != "revoked" || got["key_exposed"] != true {
		t.Errorf("%v", got)
	}
	f.do(f.admin, "POST", path+"/renew", "", http.StatusBadRequest)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded","replace":true}`, http.StatusAccepted)
	second := f.waitFor(cert, first.ID.String())
	if got := f.get(path); got["status"] != "issued" || got["key_exposed"] != false || crypto.SameCertificateKey(first.LeafPEM, second.LeafPEM) {
		t.Errorf("%v", got)
	}
}

func TestCompose_nothingToTrust(t *testing.T) {
	f := newCAApp(t)
	crl := "/crl/" + f.crlID() + ".crl"
	for _, method := range []string{"GET", "HEAD"} {
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, httptest.NewRequest(method, crl, nil))
		if w.Code != http.StatusOK || w.Header().Get("Content-Length") == "" || w.Header().Get("Content-Type") != "application/pkix-crl" || method == "GET" && w.Body.Len() == 0 {
			t.Errorf("%s: %d %v", method, w.Code, w.Header())
		}
	}
	f.do(f.admin, "POST", "/issuers/"+f.issuer+"/authorities/"+f.authority+"/revoke", `{"reason":"key_compromise"}`, http.StatusOK)
	out := f.do(f.admin, "GET", "/issuers/"+f.issuer+"/trust-bundle", "", http.StatusConflict)
	if e := out["error"].(map[string]any); e["code"] != "no_trusted_ca" || !strings.Contains(e["message"].(string), "must stop using it") {
		t.Errorf("%v", out)
	}
}

func (f *caApp) crlID() string {
	f.Helper()
	a, err := f.st.Tenant(domain.DefaultTenant).GetAuthority(f.Context(), uuid.MustParse(f.authority))
	if err != nil || a == nil {
		f.Fatal(err)
	}
	return a.CRLID
}
