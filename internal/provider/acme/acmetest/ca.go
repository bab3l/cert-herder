// Package acmetest provides a fake ACME server.
package acmetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// CA is a minimal ACME server. It does not check signatures or challenges.
type CA struct {
	*httptest.Server
	Key    *ecdsa.PrivateKey
	issuer *x509.Certificate

	// Settings. Change them only while no request is running.
	Kind           string // of challenge offered
	AuthzStatus    string // after the challenge is submitted; "valid" by default
	AuthzError     string // why a challenge is invalid; "{account key}" becomes the thumbprint of the account's key
	RefuseReplaces bool
	Hang           string // path prefix that never answers
	BeforeFinalize func()
	RenewalInfo    http.HandlerFunc  // not found if nil
	NoRenewalInfo  bool              // leaves renewal information out of the directory
	EAB            map[string][]byte // key ID to HMAC key; if set, accounts need one of them
	EABOnce        bool              // refuses a second account with the same key ID
	NotBefore      time.Time         // of new certificates; a minute ago if zero
	NotAfter       time.Time         // in an hour if zero
	OmitName       string            // left out of new certificates

	mu       sync.Mutex
	names    []string
	accounts map[string]string // key to URL, of accounts that the CA knows
	bindings map[string]bool   // EAB key IDs used

	// What has happened. Read these only while no request is running.
	Submitted       map[string]bool
	Replaces        []string // one per order request
	Cert            []byte
	Accounts        int // registered
	FinalizeStarted bool
}

// New starts a CA, and makes ACME clients in this process trust its TLS certificate.
func New(t *testing.T) *CA {
	t.Helper()
	ca := &CA{Kind: "dns-01", AuthzStatus: "valid", Submitted: map[string]bool{}, accounts: map[string]string{}, bindings: map[string]bool{}}
	var err error
	if ca.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	ca.issuer = &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake CA"}, SubjectKeyId: []byte{1, 2, 3},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	ca.Server = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	t.Cleanup(func() {
		ca.CloseClientConnections()
		ca.Close()
	})
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEGO_CA_CERTIFICATES", file)
	return ca
}

func (ca *CA) serve(w http.ResponseWriter, r *http.Request) {
	var jws struct{ Protected, Payload string }
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &jws)
	if ca.Hang != "" && strings.HasPrefix(r.URL.Path, ca.Hang) {
		// The body has been read, so the server notices when the client goes away.
		<-r.Context().Done()
		return
	}
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	w.Header().Set("Replay-Nonce", "nonce")
	protected, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
	var header struct {
		Kid string
		JWK json.RawMessage
	}
	_ = json.Unmarshal(protected, &header)
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	base, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if base == "finalize" && ca.BeforeFinalize != nil {
		ca.BeforeFinalize()
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	order := map[string]any{"status": "ready", "finalize": ca.URL + "/finalize", "certificate": ca.URL + "/cert"}
	switch base {
	case "dir":
		dir := map[string]any{
			"newNonce": ca.URL + "/nonce", "newAccount": ca.URL + "/account", "newOrder": ca.URL + "/order",
			"meta": map[string]bool{"externalAccountRequired": ca.EAB != nil},
		}
		if !ca.NoRenewalInfo {
			dir["renewalInfo"] = ca.URL + "/renewal-info"
		}
		reply(dir)
	case "nonce":
	case "account":
		if uri := ca.accounts[string(header.JWK)]; uri != "" {
			w.Header().Set("Location", uri)
			reply(map[string]string{"status": "valid"})
			return
		}
		if ca.EAB != nil && !ca.bound(payload) {
			w.WriteHeader(http.StatusUnauthorized)
			reply(map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "unknown external account"})
			return
		}
		ca.Accounts++
		uri := fmt.Sprintf("%s/account/%d", ca.URL, ca.Accounts)
		ca.accounts[string(header.JWK)] = uri
		w.Header().Set("Location", uri)
		w.WriteHeader(http.StatusCreated)
		reply(map[string]string{"status": "valid"})
	case "order":
		if !slices.Contains(slices.Collect(maps.Values(ca.accounts)), header.Kid) {
			w.WriteHeader(http.StatusBadRequest)
			reply(map[string]string{"type": "urn:ietf:params:acme:error:accountDoesNotExist", "detail": "no such account"})
			return
		}
		var req struct {
			Identifiers []map[string]string
			Replaces    string
		}
		_ = json.Unmarshal(payload, &req)
		ca.Replaces = append(ca.Replaces, req.Replaces)
		if ca.RefuseReplaces && req.Replaces != "" {
			w.WriteHeader(http.StatusForbidden)
			reply(map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "not your certificate"})
			return
		}
		ca.names = nil
		var authzs []string
		for i, n := range req.Identifiers {
			ca.names = append(ca.names, n["value"])
			authzs = append(authzs, fmt.Sprintf("%s/authz/%d", ca.URL, i))
		}
		order["identifiers"], order["authorizations"] = req.Identifiers, authzs
		w.Header().Set("Location", ca.URL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		reply(order)
	case "authz", "challenge":
		var i int
		_, _ = fmt.Sscan(id, &i)
		name, wildcard := strings.CutPrefix(ca.names[i], "*.")
		if base == "challenge" {
			ca.Submitted[id] = true
			w.Header().Set("Link", fmt.Sprintf(`<%s/authz/%s>;rel="up"`, ca.URL, id))
		}
		status := "pending"
		if ca.Submitted[id] {
			status = ca.AuthzStatus
		}
		challenge := map[string]any{"type": ca.Kind, "status": status, "url": ca.URL + "/challenge/" + id, "token": "token" + id}
		if status == "invalid" {
			challenge["error"] = map[string]string{"type": "urn:ietf:params:acme:error:dns", "detail": ca.authzError()}
		}
		if base == "challenge" {
			reply(challenge)
			return
		}
		reply(map[string]any{
			"status": status, "wildcard": wildcard, "identifier": map[string]string{"type": "dns", "value": name},
			"challenges": []any{challenge},
		})
	case "finalize":
		ca.FinalizeStarted = true
		var req struct{ CSR string }
		_ = json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			panic(err)
		}
		ca.Cert = ca.Sign(csr.DNSNames, csr.PublicKey)
		order["status"] = "valid"
		reply(order)
	case "cert":
		_, _ = w.Write(ca.Cert)
	case "renewal-info":
		if ca.RenewalInfo == nil {
			http.NotFound(w, r)
			return
		}
		ca.RenewalInfo(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (ca *CA) authzError() string {
	if ca.AuthzError == "" {
		return "no TXT record"
	}
	for raw := range ca.accounts { // the only one, in the tests that need this
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON([]byte(raw)); err != nil {
			panic(err)
		}
		sum, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			panic(err)
		}
		return strings.ReplaceAll(ca.AuthzError, "{account key}", base64.RawURLEncoding.EncodeToString(sum))
	}
	return ca.AuthzError
}

// bound reports whether an account request proves knowledge of an external account's key.
func (ca *CA) bound(payload []byte) bool {
	var req struct {
		ExternalAccountBinding struct{ Protected, Payload, Signature string }
	}
	_ = json.Unmarshal(payload, &req)
	b := req.ExternalAccountBinding
	header, _ := base64.RawURLEncoding.DecodeString(b.Protected)
	var h struct{ Kid string }
	_ = json.Unmarshal(header, &h)
	key, known := ca.EAB[h.Kid]
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, b.Protected+"."+b.Payload)
	sum, _ := base64.RawURLEncoding.DecodeString(b.Signature)
	if !known || !hmac.Equal(sum, mac.Sum(nil)) || ca.EABOnce && ca.bindings[h.Kid] {
		return false
	}
	ca.bindings[h.Kid] = true
	return true
}

// ForgetAccounts makes the CA forget every account.
func (ca *CA) ForgetAccounts() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	clear(ca.accounts)
}

// Sign returns a certificate for the names in PEM form.
func (ca *CA) Sign(names []string, pub any) []byte {
	notBefore, notAfter := ca.NotBefore, ca.NotAfter
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Minute)
	}
	if notAfter.IsZero() {
		notAfter = time.Now().Add(time.Hour)
	}
	names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == ca.OmitName })
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0x87654321), DNSNames: names,
		NotBefore: notBefore, NotAfter: notAfter,
	}, ca.issuer, pub, ca.Key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Request returns a certificate to order from this CA.
func (ca *CA) Request(names ...string) *domain.Certificate {
	return &domain.Certificate{
		ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMECustom, CustomACMEURL: ca.URL + "/dir",
		ChallengeType: domain.ChallengeDNS01, Domains: names,
	}
}
