package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

// fakeCA is a minimal ACME server. It does not check signatures or challenges.
type fakeCA struct {
	*httptest.Server
	key    *ecdsa.PrivateKey
	issuer *x509.Certificate

	// Settings, read by the handlers.
	kind            string // of challenge offered
	authzStatus     string // after the challenge is submitted; "valid" by default
	refuseReplaces  bool
	hang            string // path prefix that never answers
	beforeFinalize  func()
	renewalInfo     http.HandlerFunc
	noRenewalInfo   bool
	mu              sync.Mutex
	names           []string
	submitted       map[string]bool
	replaces        []string // one per order request
	cert            []byte
	finalizeStarted bool
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	ca := &fakeCA{kind: "dns-01", authzStatus: "valid", submitted: map[string]bool{}}
	var err error
	if ca.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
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

func (ca *fakeCA) serve(w http.ResponseWriter, r *http.Request) {
	var jws struct{ Payload string }
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &jws)
	if ca.hang != "" && strings.HasPrefix(r.URL.Path, ca.hang) {
		// The body has been read, so the server notices when the client goes away.
		<-r.Context().Done()
		return
	}
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	w.Header().Set("Replay-Nonce", "nonce")
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	base, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if base == "finalize" && ca.beforeFinalize != nil {
		ca.beforeFinalize()
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	order := map[string]any{"status": "ready", "finalize": ca.URL + "/finalize", "certificate": ca.URL + "/cert"}
	switch base {
	case "dir":
		dir := map[string]string{"newNonce": ca.URL + "/nonce", "newAccount": ca.URL + "/account", "newOrder": ca.URL + "/order"}
		if !ca.noRenewalInfo {
			dir["renewalInfo"] = ca.URL + "/renewal-info"
		}
		reply(dir)
	case "nonce":
	case "account":
		w.Header().Set("Location", ca.URL+"/account/1")
		w.WriteHeader(http.StatusCreated)
		reply(map[string]string{"status": "valid"})
	case "order":
		var req struct {
			Identifiers []map[string]string
			Replaces    string
		}
		_ = json.Unmarshal(payload, &req)
		ca.replaces = append(ca.replaces, req.Replaces)
		if ca.refuseReplaces && req.Replaces != "" {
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
			ca.submitted[id] = true
			w.Header().Set("Link", fmt.Sprintf(`<%s/authz/%s>;rel="up"`, ca.URL, id))
		}
		status := "pending"
		if ca.submitted[id] {
			status = ca.authzStatus
		}
		challenge := map[string]any{"type": ca.kind, "status": status, "url": ca.URL + "/challenge/" + id, "token": "token" + id}
		if status == "invalid" {
			challenge["error"] = map[string]string{"type": "urn:ietf:params:acme:error:dns", "detail": "no TXT record"}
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
		ca.finalizeStarted = true
		var req struct{ CSR string }
		_ = json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			panic(err)
		}
		ca.cert = ca.sign(csr.DNSNames, csr.PublicKey)
		order["status"] = "valid"
		reply(order)
	case "cert":
		_, _ = w.Write(ca.cert)
	case "renewal-info":
		ca.renewalInfo(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (ca *fakeCA) sign(names []string, pub any) []byte {
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0x87654321), DNSNames: names,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}, ca.issuer, pub, ca.key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (ca *fakeCA) request(names ...string) *domain.Certificate {
	return &domain.Certificate{
		ProviderKind: domain.ProviderKindACME, ACMEProvider: domain.ACMECustom, CustomACMEURL: ca.URL + "/dir",
		ChallengeType: domain.ChallengeDNS01, Domains: names,
	}
}

type memAccounts struct {
	mu   sync.Mutex
	rows map[string][]byte
}

func (m *memAccounts) GetACMEAccountKeyEnc(ctx context.Context, dir, kid string) (uuid.UUID, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uuid.Nil, m.rows[dir+kid], ctx.Err()
}

func (m *memAccounts) SaveACMEAccountKeyEnc(ctx context.Context, dir, kid string, enc []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string][]byte{}
	}
	m.rows[dir+kid] = enc
	return ctx.Err()
}
