package app

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestCollecting(t *testing.T) {
	f := newAccessFixture(t)
	tenant := f.tenant("collect")
	st := f.st.Tenant(tenant)
	admin := f.key(tenant, domain.RoleAdmin, nil)
	id := f.create(admin, "/certificates", `{"name":"icinga","provider_kind":"manual","domains":["icinga.checks.test"]}`)
	certID := uuid.MustParse(id)
	leaf, key := keyPair(t)
	add := func(withKey bool) string {
		t.Helper()
		v := &domain.CertificateVersion{ProviderKind: domain.ProviderKindACME, CertificateID: certID, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), LeafPEM: leaf, ChainPEM: leaf}
		if withKey {
			v.PrivateKeyPEM = key
		}
		if err := st.InsertCertificateVersion(t.Context(), v); err != nil {
			t.Fatal(err)
		}
		return v.ID.String()
	}
	get := func(path string, status int) string {
		t.Helper()
		w := f.do(admin, "GET /api/v1/certificates/"+id+path, "")
		if w.Code != status {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	state := func() (collected, uncollected bool) {
		t.Helper()
		var dto struct {
			CollectedAt      *time.Time `json:"collected_at"`
			UncollectedSince *time.Time `json:"uncollected_since"`
		}
		if err := json.Unmarshal([]byte(get("", http.StatusOK)), &dto); err != nil {
			t.Fatal(err)
		}
		return dto.CollectedAt != nil, dto.UncollectedSince != nil
	}
	expect := func(when string, collected, uncollected bool) {
		t.Helper()
		if c, u := state(); c != collected || u != uncollected {
			t.Errorf("%s: collected %v, uncollected %v", when, c, u)
		}
	}
	pfx := func(version, body string, status int) []byte {
		t.Helper()
		w := f.do(admin, "POST /api/v1/certificates/"+id+"/versions/"+version+"/pfx", body)
		if w.Code != status {
			t.Fatalf("PFX %s %s: %d %s", version, body, w.Code, w.Body)
		}
		if status == http.StatusOK && (w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Certificate-Version") == "" ||
			w.Header().Get("Content-Type") != "application/x-pkcs12") {
			t.Errorf("headers %v", w.Header())
		}
		return w.Body.Bytes()
	}

	first := add(true)
	expect("first version", false, false)
	// Without the key, nothing is collected.
	if body := get("/versions/current/bundle.pem", http.StatusOK); strings.Contains(body, "PRIVATE KEY") || strings.Count(body, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("bundle without key: %s", body)
	}
	get("/versions/current/bundle.pem?key=yes", http.StatusBadRequest)
	expect("certificate only", false, false)

	const password = "correct horse battery"
	for _, format := range []string{"", "modern", "legacy"} {
		file := pfx("current", `{"password":"`+password+`","format":"`+format+`"}`, http.StatusOK)
		private, cert, chain, err := pkcs12.DecodeChain(file, password)
		if err != nil {
			t.Fatalf("%q: %v", format, err)
		}
		block, _ := pem.Decode(leaf)
		if !slices.Equal(cert.Raw, block.Bytes) || len(chain) != 1 || !private.(interface{ Public() crypto.PublicKey }).Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey) {
			t.Errorf("%q: wrong content", format)
		}
	}
	for _, body := range []string{
		`{}`, `{"password":""}`, `{"password":"elevenchars"}`, `{"password":"` + strings.Repeat("x", 300) + `"}`,
		`{"password":"with a clef 𝄞 in it"}`, `{"password":"pässword is not ASCII"}`, `{"password":"` + password + `","format":"other"}`,
	} {
		pfx("current", body, http.StatusBadRequest)
	}
	expect("downloaded", true, false)

	second := add(true)
	expect("renewed", false, true)
	add(true)
	expect("renewed twice", false, true)
	// An old key does not help.
	get("/versions/"+first+"/private-key", http.StatusOK)
	expect("old key read", false, true)
	get("/versions/current/bundle.pem", http.StatusOK)
	expect("new certificate without key", false, true)
	if body := get("/versions/current/bundle.pem?key=true", http.StatusOK); !strings.HasSuffix(body, string(key)) || strings.Count(body, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("bundle: %s", body)
	}
	expect("bundle", true, false)

	// A key held elsewhere cannot be collected.
	add(false)
	expect("without key", false, false)
	pfx("current", `{"password":"`+password+`"}`, http.StatusNotFound)
	get("/versions/current/private-key", http.StatusNotFound)
	get("/versions/current/bundle.pem?key=true", http.StatusNotFound)

	events, err := f.st.ListRecent(t.Context(), tenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	reads := map[string]int{}
	for _, e := range events {
		if e.Action == domain.AuditKeyRead {
			reads[e.Details["format"]]++
			if e.Details["version_id"] == "" || e.Details["version_id"] == second {
				t.Errorf("event %+v", e)
			}
		}
		for _, v := range e.Details {
			if strings.Contains(v, password) {
				t.Errorf("password in the audit log: %+v", e)
			}
		}
	}
	if reads["pfx-modern"] != 2 || reads["pfx-legacy"] != 1 || reads["pem"] != 1 || reads[""] != 1 {
		t.Errorf("audited %v", reads)
	}

	// Only those who may read keys may ask for one.
	viewer := f.key(tenant, domain.RoleViewer, nil)
	for _, route := range []string{"/versions/" + first + "/bundle.pem?key=true", "/versions/" + first + "/private-key"} {
		if w := f.do(viewer, "GET /api/v1/certificates/"+id+route, ""); w.Code != http.StatusForbidden {
			t.Errorf("viewer, %s: %d", route, w.Code)
		}
	}
}

// keyPair returns a certificate and its key in PEM.
func keyPair(t *testing.T) (cert, key []byte) {
	t.Helper()
	private, der := selfSignedPair(t)
	b, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}
