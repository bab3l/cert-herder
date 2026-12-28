package app

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// publicKey is enough to have a certificate made for somebody else's key.
type publicKey struct {
	crypto.Signer
	key crypto.PublicKey
}

func (p publicKey) Public() crypto.PublicKey { return p.key }

// newVaultPKI returns the address of a Vault with a PKI mount. fault, if it returns a status, answers instead.
func newVaultPKI(t *testing.T, fault func(path string) (int, string)) string {
	root := certtest.CA(t, nil, "root")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		answer := func(status int, v any) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		if status, message := fault(path); status != 0 {
			answer(status, map[string]any{"errors": []string{message}})
			return
		}
		switch path {
		case "auth/approle/login":
			answer(http.StatusOK, map[string]any{"auth": map[string]any{"client_token": "the-token", "lease_duration": 3600}})
		case "pki/sign/web":
			var body struct{ CSR string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			b, _ := pem.Decode([]byte(body.CSR))
			csr, err := x509.ParseCertificateRequest(b.Bytes)
			if err != nil {
				t.Error(err)
				return
			}
			leaf := certtest.Server(t, root, "v.test", certtest.WithKey(publicKey{key: csr.PublicKey}), certtest.Change(func(c *x509.Certificate) {
				c.Subject = pkix.Name{CommonName: "v.test"}
				c.DNSNames = []string{"v.test"}
			}))
			answer(http.StatusOK, map[string]any{"data": map[string]any{"certificate": string(leaf.PEM()), "issuing_ca": string(root.PEM())}})
		case "pki/cert/ca_chain":
			answer(http.StatusOK, map[string]any{"data": map[string]any{"certificate": string(root.PEM())}})
		default:
			answer(http.StatusOK, map[string]any{"data": map[string]any{}})
		}
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestCompose_vaultPKIRevocation(t *testing.T) {
	var refuse atomic.Bool
	var signed atomic.Int32
	url := newVaultPKI(t, func(path string) (int, string) {
		if strings.HasPrefix(path, "pki/sign") {
			signed.Add(1)
		}
		if path == "pki/revoke" && refuse.Load() {
			return http.StatusForbidden, "permission denied"
		}
		return 0, ""
	})
	f := &caApp{composed: newComposed(t, nil, nil)}
	f.admin = f.key(domain.DefaultTenant)
	f.issuer = f.post("/issuers", `{"name":"v","type":"vault_pki","config":{"address":"`+url+`","role":"web","auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush"}}`)["id"].(string)
	path := "/certificates/" + f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+f.issuer+`"}`)["id"].(string)
	csr := csrBody(t)
	f.do(f.admin, "POST", path+"/sign-csr", csr, http.StatusCreated)

	refuse.Store(true)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusBadRequest)
	if got := f.get(path + "/versions/current"); got["revoked_at"] != nil {
		t.Errorf("Vault did not revoke it: %v", got)
	}
	refuse.Store(false)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusOK)
	f.do(f.admin, "POST", path+"/sign-csr", csr, http.StatusCreated)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusOK)
	// Vault has revoked it already, but learns nothing of the key, so it must not be asked to sign it.
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"key_compromise"}`, http.StatusOK)
	twin := "/certificates/" + f.post("/certificates", `{"name":"twin","domains":["v.test"],"issuer_id":"`+f.issuer+`"}`)["id"].(string)
	if out := f.do(f.admin, "POST", twin+"/sign-csr", csr, http.StatusBadRequest); !strings.Contains(fmt.Sprint(out), "make a new one") || signed.Load() != 2 {
		t.Errorf("signed %d times: %v", signed.Load(), out)
	}
	if got := f.get(path + "/versions/current"); got["revoked_at"] == nil || got["revocation_reason"] != "superseded" {
		t.Errorf("the first revocation counts: %v", got)
	}
}

func TestCompose_vaultPKIFaults(t *testing.T) {
	type fault struct {
		status  int
		message string
	}
	for name, c := range map[string]struct {
		faults map[string]fault // by the start of the path
		down   bool
		status int
		want   string
	}{
		"down":          {down: true, status: http.StatusServiceUnavailable, want: "cannot be reached"},
		"sealed":        {faults: map[string]fault{"": {503, "Vault is sealed"}}, status: http.StatusServiceUnavailable, want: "sealed"},
		"sealed later":  {faults: map[string]fault{"pki/": {503, "Vault is sealed"}}, status: http.StatusServiceUnavailable, want: "sealed"},
		"login refused": {faults: map[string]fault{"auth/": {400, "invalid role hush-role or secret hush-secret"}}, status: http.StatusBadGateway, want: "refused cert-herder's login"},
		"busy":          {faults: map[string]fault{"pki/": {429, "quota exceeded"}}, status: http.StatusServiceUnavailable, want: "busy"},
		"failing":       {faults: map[string]fault{"pki/": {500, "internal detail"}}, status: http.StatusBadGateway, want: "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			var broken atomic.Bool
			url := newVaultPKI(t, func(path string) (int, string) {
				for prefix, f := range c.faults {
					if broken.Load() && strings.HasPrefix(path, prefix) {
						return f.status, f.message
					}
				}
				return 0, ""
			})
			f := &caApp{composed: newComposed(t, nil, nil)}
			f.admin = f.key(domain.DefaultTenant)
			issuer := func(url string) string {
				return `{"name":"` + uuid.NewString() + `","type":"vault_pki","config":{"address":"` + url + `","role":"web","auth":{"method":"approle","role_id":"hush-role"}},"secrets":{"secret_id":"hush-secret"}}`
			}
			good := f.post("/issuers", issuer(url))["id"].(string)
			path := "/certificates/" + f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+good+`"}`)["id"].(string)
			f.do(f.admin, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)

			// Another issuer has no login yet.
			broken.Store(true)
			if c.down {
				url = "http://127.0.0.1:1"
			}
			bad := f.post("/issuers", issuer(url))["id"].(string)
			f.do(f.admin, "PATCH", path, `{"issuer_id":"`+bad+`"}`, http.StatusOK)
			leaf, badID := certtest.Server(t, nil, "v.test"), uuid.MustParse(bad)
			if err := f.st.Tenant(domain.DefaultTenant).InsertCertificateVersion(t.Context(), &domain.CertificateVersion{
				CertificateID: uuid.MustParse(strings.TrimPrefix(path, "/certificates/")), LeafPEM: leaf.PEM(), NotAfter: leaf.NotAfter,
				ProviderKind: domain.ProviderKindInternal, IssuerID: &badID, NewKey: true,
			}); err != nil {
				t.Fatal(err)
			}
			for range 2 { // the second time without asking Vault, after some of these
				for _, r := range [][3]string{
					{"POST", path + "/sign-csr", csrBody(t)},
					{"GET", "/issuers/" + bad + "/trust-bundle"},
					{"POST", path + "/versions/current/revoke", `{"reason":"superseded"}`},
				} {
					e := f.do(f.admin, r[0], r[1], r[2], c.status)["error"].(map[string]any)
					message := e["message"].(string)
					if !strings.Contains(message, c.want) {
						t.Errorf("%s: got %v, want %q", r[1], e, c.want)
					}
					for _, detail := range []string{"hush-role", "internal detail", "127.0.0.1"} {
						if strings.Contains(message, detail) {
							t.Errorf("%s: %q is only for the log", r[1], detail)
						}
					}
				}
			}
			if got := f.get(path); got["status"] != "revoked" || got["latest_version"].(map[string]any)["revoked_at"] != nil || got["latest_version"].(map[string]any)["revocation_pending"] != true {
				t.Errorf("the decision was lost, or the CA's part taken for done: %v", got)
			}
			for _, secret := range []string{"hush-secret", "the-token"} {
				if strings.Contains(f.logs.String()+f.seen.String(), secret) {
					t.Errorf("%s was revealed", secret)
				}
			}
		})
	}
}

// Vault refuses at first. What was decided counts from the start, and nothing can be stored while Vault is asked.
func TestCompose_vaultRefusesRevocation(t *testing.T) {
	var refuse atomic.Bool
	var asked atomic.Int32
	var during func()
	url := newVaultPKI(t, func(path string) (int, string) {
		if path != "pki/revoke" {
			return 0, ""
		}
		asked.Add(1)
		during()
		if refuse.Load() {
			return http.StatusForbidden, "permission denied"
		}
		return 0, ""
	})
	f := &caApp{composed: newComposed(t, nil, nil)}
	f.admin = f.key(domain.DefaultTenant)
	f.issuer = f.post("/issuers", `{"name":"v","type":"vault_pki","config":{"address":"`+url+`","role":"web","auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush"}}`)["id"].(string)
	profile := f.post("/profiles", `{"name":"p","usage":"server","key_type":"ec256","reuse_key":true,"name_patterns":["**"]}`)["id"].(string)
	path := "/certificates/" + f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+f.issuer+`","profile_id":"`+profile+`"}`)["id"].(string)
	id := uuid.MustParse(strings.TrimPrefix(path, "/certificates/"))
	f.do(f.admin, "POST", path+"/issue", "", http.StatusAccepted)
	v := f.waitFor(id.String(), "")
	st := f.st.Tenant(domain.DefaultTenant)
	during = func() {
		late := certtest.Server(t, nil, "v.test")
		if err := st.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: id, LeafPEM: late.PEM(), NotAfter: late.NotAfter, NewKey: true}); !errors.Is(err, port.ErrRevoked) {
			t.Errorf("a renewal that ended after the decision: %v", err)
		}
	}
	refuse.Store(true)
	const body = `{"reason":"key_compromise","replace":true}`
	for range 2 {
		out := f.do(f.admin, "POST", path+"/versions/current/revoke", body, http.StatusBadRequest)
		if fmt.Sprint(out["revoked"], out["still_valid"], out["job"]) != fmt.Sprint([]any{}, []any{v.ID}, nil) || !strings.Contains(fmt.Sprint(out["error"]), "still has to revoke") {
			t.Errorf("%v", out)
		}
	}
	if yes, err := st.KeyCompromised(t.Context(), v.PublicKeyHash); err != nil || !yes {
		t.Errorf("the key is not recorded: %v", err)
	}
	got := f.get(path)
	latest := got["latest_version"].(map[string]any)
	if got["status"] != "revoked" || got["key_exposed"] != true || latest["revocation_pending"] != true || latest["revoked_at"] != nil {
		t.Errorf("%v", got)
	}
	refuse.Store(false)
	f.do(f.admin, "POST", path+"/versions/"+v.ID.String()+"/revoke", body, http.StatusAccepted)
	next := f.waitFor(id.String(), v.ID.String())
	if next.PublicKeyHash == v.PublicKeyHash || asked.Load() != 3 {
		t.Errorf("the same key again, or asked %d times", asked.Load())
	}
	if got := f.get(path + "/versions/" + v.ID.String()); got["revoked_at"] == nil || got["revocation_pending"] != nil {
		t.Errorf("%v", got)
	}
}
