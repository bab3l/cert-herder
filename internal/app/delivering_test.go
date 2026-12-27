package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/provider/acme/acmetest"
)

// vaultServer is a KV version 2 mount called kv.
type vaultServer struct {
	mu      sync.Mutex
	sealed  bool
	entries map[string]string // version ID by path
}

func (v *vaultServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	path, isData := strings.CutPrefix(r.URL.Path, "/v1/kv/data/")
	switch {
	case v.sealed:
		w.WriteHeader(http.StatusServiceUnavailable)
	case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
		_, _ = io.WriteString(w, `{"data":{"path":"kv/","type":"kv","options":{"version":"2"}}}`)
	case isData && r.Method == http.MethodPost:
		var in struct {
			Data struct {
				VersionID string `json:"version_id"`
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		v.entries[path] = in.Data.VersionID
		_, _ = io.WriteString(w, `{"data":{"version":1}}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (v *vaultServer) seal(on bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sealed = on
}

func (v *vaultServer) has(path string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.entries[path] != ""
}

// Whatever stores a version or changes where one belongs must say so. Otherwise it is delivered only when the
// service next looks for missing deliveries, which never happens here.
func TestCompose_deliversAtOnce(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	t.Cleanup(cleanup)
	ca := acmetest.New(t)
	ca.Kind = "http-01"
	vault := &vaultServer{entries: map[string]string{}}
	srv := httptest.NewServer(vault)
	defer srv.Close()

	h, start := compose(cfg, st, 24*time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	wait := start(ctx)
	defer func() { cancel(); wait() }()
	key, err := st.Tenant(domain.DefaultTenant).CreateCredential(t.Context(), &domain.Credential{Name: "k", Role: domain.RoleAdmin, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var out struct{ ID string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.ID
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		// Less than the minute after which a failed delivery is repeated by itself.
		for began := time.Now(); !ok(); {
			if time.Since(began) > 45*time.Second {
				t.Fatalf("%s: not at once", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	delivered := func(what, path string) {
		t.Helper()
		until(what, func() bool { return vault.has(path) })
	}
	dest := do("POST", "/destinations", `{"name":"vault","type":"vault_kv","config":{"address":"`+srv.URL+`","mount":"kv","path_template":"{name}","auth":{"method":"token"}},"secrets":{"token":"t"}}`, 201)

	manual := func(name, extra string) string {
		return do("POST", "/certificates", `{"name":"`+name+`","provider_kind":"manual","domains":["`+name+`.test"]`+extra+`}`, 201)
	}
	upload := func(id, name string) { do("POST", "/certificates/"+id+"/versions", uploadBody(t, name+".test"), 201) }

	upload(manual("uploaded", `,"destination_ids":["`+dest+`"]`), "uploaded")
	delivered("upload", "uploaded")

	later := manual("later", "")
	upload(later, "later")
	do("PATCH", "/certificates/"+later, `{"destination_ids":["`+dest+`"]}`, 200)
	delivered("new destination", "later")

	issuer := do("POST", "/issuers", `{"name":"ca","type":"acme","config":{"directory_url":"`+ca.URL+`/dir","contact_email":"ops@team.test"}}`, 201)
	issued := do("POST", "/certificates", `{"name":"issued","provider_kind":"acme","challenge_type":"http-01","domains":["issued.test"],"issuer_id":"`+issuer+`","destination_ids":["`+dest+`"]}`, 201)
	do("POST", "/certificates/"+issued+"/issue", "", http.StatusAccepted)
	delivered("issued", "issued")

	vault.seal(true)
	waiting := manual("waiting", `,"destination_ids":["`+dest+`"]`)
	upload(waiting, "waiting")
	until("error", func() bool {
		req := httptest.NewRequest("GET", "/api/v1/certificates/"+waiting+"/deliveries", nil)
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return strings.Contains(w.Body.String(), "status 503") && strings.Contains(w.Body.String(), "next_attempt_at")
	})
	vault.seal(false)
	do("PATCH", "/destinations/"+dest, `{}`, 200)
	delivered("changed destination", "waiting")
}

func uploadBody(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), "force": true,
	})
	return string(b)
}
