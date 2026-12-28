package app

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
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
	url := newVaultPKI(t, func(path string) (int, string) {
		if path == "pki/revoke" && refuse.Load() {
			return http.StatusForbidden, "permission denied"
		}
		return 0, ""
	})
	f := &caApp{composed: newComposed(t, nil, nil)}
	f.admin = f.key(domain.DefaultTenant)
	f.issuer = f.post("/issuers", `{"name":"v","type":"vault_pki","config":{"address":"`+url+`","role":"web","auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush"}}`)["id"].(string)
	path := "/certificates/" + f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+f.issuer+`"}`)["id"].(string)
	f.do(f.admin, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)

	refuse.Store(true)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusBadRequest)
	if got := f.get(path + "/versions/current"); got["revoked_at"] != nil {
		t.Errorf("Vault did not revoke it: %v", got)
	}
	refuse.Store(false)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"superseded"}`, http.StatusNoContent)
	f.do(f.admin, "POST", path+"/versions/current/revoke", `{"reason":"key_compromise"}`, http.StatusNoContent)
	if got := f.get(path + "/versions/current"); got["revoked_at"] == nil || got["revocation_reason"] != "superseded" {
		t.Errorf("the first revocation counts: %v", got)
	}
}
