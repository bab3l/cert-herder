package storage

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// testCertificate makes a self-signed certificate and its key.
func testCertificate(t *testing.T, notBefore time.Time) (cert, key []byte, leaf *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(notBefore.UnixNano()),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		DNSNames:     []string{"app.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), leaf
}

func testDelivery(t *testing.T, certificateID uuid.UUID, sequence int64) port.DeliveryRequest {
	t.Helper()
	// Later versions have earlier dates, to show that dates do not decide.
	notBefore := issued.Add(-time.Duration(sequence) * time.Hour)
	cert, key, leaf := testCertificate(t, notBefore)
	chain, _, _ := testCertificate(t, notBefore.Add(-time.Hour))
	return port.DeliveryRequest{
		Path:          "certs/app",
		CertificateID: certificateID,
		VersionID:     uuid.New(),
		Sequence:      sequence,
		Names:         leaf.DNSNames,
		NotAfter:      leaf.NotAfter,
		Fingerprint:   fingerprint(leaf),
		Certificate:   port.StoredCertificate{CertificatePEM: cert, ChainPEM: chain, PrivateKeyPEM: key},
	}
}

// fakeKV is a KV version 2 mount called "kv".
type fakeKV struct {
	mu      sync.Mutex
	secrets map[string]*fakeSecret
	writes  int
	mount   map[string]any
	// noMountList makes the server answer 404 when asked for all mounts.
	noMountList bool
	// fail, if set, may answer a request in place of the mount.
	fail func(w http.ResponseWriter, r *http.Request) bool
	// beforeWrite runs before a write is checked, to simulate another writer.
	beforeWrite func()
}

type fakeSecret struct {
	version int
	deleted bool
	data    map[string]any
}

func newFakeKV(t *testing.T) (*fakeKV, *VaultKV) {
	t.Helper()
	f := &fakeKV{
		secrets: map[string]*fakeSecret{},
		mount:   map[string]any{"path": "kv/", "type": "kv", "options": map[string]string{"version": "2"}},
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := vaultclient.New(vaultclient.Config{Address: srv.URL, AllowHTTP: true, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewVaultKV(c, "kv")
	if err != nil {
		t.Fatal(err)
	}
	return f, d
}

func (f *fakeKV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, msgs ...string) { reply(status, map[string]any{"errors": msgs}) }
	if f.fail != nil && f.fail(w, r) {
		return
	}
	if r.URL.Path == "/v1/auth/token/lookup-self" {
		reply(200, map[string]any{"data": map[string]any{"ttl": 0}})
		return
	}
	if r.URL.Path == "/v1/sys/internal/ui/mounts" && !f.noMountList {
		reply(200, map[string]any{"data": map[string]any{}})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/kv/data/") {
		reply(200, map[string]any{"data": f.mount})
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/v1/kv/data/")
	if !ok {
		fail(404, "no handler for route")
		return
	}
	s := f.secrets[path]
	if r.Method == http.MethodGet {
		switch {
		case s == nil:
			fail(404)
		case s.deleted:
			reply(404, map[string]any{"data": map[string]any{"data": nil, "metadata": map[string]any{"version": s.version}}})
		default:
			reply(200, map[string]any{"data": map[string]any{"data": s.data, "metadata": map[string]any{"version": s.version}}})
		}
		return
	}
	if f.beforeWrite != nil {
		f.beforeWrite()
		s = f.secrets[path]
	}
	var req struct {
		Options struct{ CAS *int }
		Data    map[string]any
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	version := 0
	if s != nil {
		version = s.version
	}
	if req.Options.CAS == nil || *req.Options.CAS != version {
		fail(400, "check-and-set parameter did not match the current version")
		return
	}
	f.writes++
	f.secrets[path] = &fakeSecret{version: version + 1, data: req.Data}
	reply(200, map[string]any{"data": map[string]any{"version": version + 1}})
}

func (f *fakeKV) entry(path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.secrets[path].data)
}

// put stores data as another writer would.
func (f *fakeKV) put(path string, data map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.secrets[path]
	if s == nil {
		s = &fakeSecret{}
		f.secrets[path] = s
	}
	s.version, s.deleted, s.data = s.version+1, false, data
}

func mustDeliver(t *testing.T, d *VaultKV, req port.DeliveryRequest, revision string) {
	t.Helper()
	got, err := d.Deliver(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	got.Written = false
	if want := (port.DeliveryState{Fingerprint: req.Fingerprint, Revision: revision}); got != want {
		t.Fatalf("deliver: got %+v, want %+v", got, want)
	}
}

func wantState(t *testing.T, d *VaultKV, fp, revision string) {
	t.Helper()
	got, err := d.Inspect(context.Background(), "certs/app")
	if err != nil {
		t.Fatal(err)
	}
	if want := (port.DeliveryState{Fingerprint: fp, Revision: revision}); got != want {
		t.Fatalf("inspect: got %+v, want %+v", got, want)
	}
}

var issued = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestVaultKV_DeliverAndRepeat(t *testing.T) {
	f, d := newFakeKV(t)
	wantState(t, d, "", "")
	id := uuid.New()
	v1 := testDelivery(t, id, 1)
	mustDeliver(t, d, v1, "1")
	mustDeliver(t, d, v1, "1")
	wantState(t, d, v1.Fingerprint, "1")

	e := f.entry("certs/app")
	cert, chain := string(v1.Certificate.CertificatePEM), string(v1.Certificate.ChainPEM)
	for field, want := range map[string]string{
		"certificate": cert, "chain": chain, "fullchain": cert + chain,
		"private_key": string(v1.Certificate.PrivateKeyPEM), "not_after": "2027-02-28T23:00:00Z",
		"fingerprint": v1.Fingerprint, "certificate_id": id.String(), "version_id": v1.VersionID.String(),
	} {
		if e[field] != want {
			t.Errorf("%s: got %v", field, e[field])
		}
	}
	if e["sequence"] != 1.0 {
		t.Errorf("sequence: got %v", e["sequence"])
	}
	if len(e) != 10 {
		t.Errorf("unexpected fields in %d-field entry", len(e))
	}

	v2 := testDelivery(t, id, 2)
	mustDeliver(t, d, v2, "2")
	state, err := d.Deliver(context.Background(), v1)
	if !errors.Is(err, ErrSuperseded) || !errors.Is(err, port.ErrRejected) {
		t.Fatalf("older version: got %v", err)
	}
	if state.Fingerprint != v2.Fingerprint || state.Revision != "2" {
		t.Fatalf("older version: state %+v", state)
	}
	wantState(t, d, v2.Fingerprint, "2")
}

func TestVaultKV_RepairsTampering(t *testing.T) {
	f, d := newFakeKV(t)
	v1 := testDelivery(t, uuid.New(), 1)
	mustDeliver(t, d, v1, "1")
	good := f.entry("certs/app")
	other := testDelivery(t, uuid.New(), 2)
	otherCert := string(other.Certificate.CertificatePEM)

	revision := 1
	for name, tc := range map[string]struct {
		change map[string]any
		fp     string // what Inspect must report
	}{
		"other certificate and key": {map[string]any{
			"certificate": otherCert, "chain": "", "fullchain": otherCert, "private_key": string(other.Certificate.PrivateKeyPEM),
		}, other.Fingerprint},
		"certificate only":  {map[string]any{"certificate": otherCert}, ""},
		"key only":          {map[string]any{"private_key": string(other.Certificate.PrivateKeyPEM)}, ""},
		"key removed":       {map[string]any{"private_key": nil}, ""},
		"full chain only":   {map[string]any{"fullchain": otherCert}, ""},
		"not a certificate": {map[string]any{"certificate": "x"}, ""},
		"wrong type":        {map[string]any{"certificate": 5}, ""},
		"sequence removed":  {map[string]any{"sequence": nil}, ""},
		"sequence raised":   {map[string]any{"sequence": 99}, v1.Fingerprint},
		"fingerprint field": {map[string]any{"fingerprint": other.Fingerprint}, v1.Fingerprint},
	} {
		t.Run(name, func(t *testing.T) {
			bad := maps.Clone(good)
			maps.Copy(bad, tc.change)
			f.put("certs/app", bad)
			revision++
			wantState(t, d, tc.fp, itoa(revision))
			revision++
			mustDeliver(t, d, v1, itoa(revision))
			wantState(t, d, v1.Fingerprint, itoa(revision))
		})
	}

	// The next version also replaces a tampered entry.
	bad := maps.Clone(good)
	bad["certificate"] = otherCert
	f.put("certs/app", bad)
	next := testDelivery(t, v1.CertificateID, 2)
	mustDeliver(t, d, next, itoa(revision+2))
}

func TestVaultKV_WithoutPrivateKey(t *testing.T) {
	f, d := newFakeKV(t)
	id := uuid.New()
	v1, v2, v3 := testDelivery(t, id, 1), testDelivery(t, id, 2), testDelivery(t, id, 3)
	v1.Certificate.PrivateKeyPEM, v3.Certificate.PrivateKeyPEM = nil, nil
	mustDeliver(t, d, v1, "1")
	if key := f.entry("certs/app")["private_key"]; key != "" {
		t.Fatalf("private_key %v", key)
	}
	mustDeliver(t, d, v2, "2")
	// A working pair is not replaced by a certificate that nobody can use without its key.
	if _, err := d.Deliver(context.Background(), v3); !errors.Is(err, port.ErrRejected) || errors.Is(err, ErrSuperseded) {
		t.Fatalf("got %v", err)
	}
	wantState(t, d, v2.Fingerprint, "2")
}

func TestVaultKV_SaysWhetherItWrote(t *testing.T) {
	_, d := newFakeKV(t)
	req := testDelivery(t, uuid.New(), 1)
	for _, want := range []bool{true, false} {
		if got, err := d.Deliver(context.Background(), req); err != nil || got.Written != want {
			t.Errorf("got %+v %v", got, err)
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestVaultKV_LeavesOtherEntriesAlone(t *testing.T) {
	f, d := newFakeKV(t)
	req := testDelivery(t, uuid.New(), 1)
	for name, data := range map[string]map[string]any{
		"foreign":           {"password": "hunter2"},
		"empty":             {},
		"looks similar":     {"certificate": string(req.Certificate.CertificatePEM), "certificate_id": "prod-web"},
		"other certificate": {"certificate_id": uuid.NewString(), "version_id": uuid.NewString()},
	} {
		f.put("certs/app", data)
		_, err := d.Deliver(context.Background(), req)
		if !errors.Is(err, port.ErrRejected) || errors.Is(err, ErrSuperseded) {
			t.Errorf("%s: got %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), "kv/certs/app") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: message %v", name, err)
		}
	}
	if f.writes != 0 {
		t.Fatalf("%d writes", f.writes)
	}
}

func TestVaultKV_PEMFieldsCanBeJoined(t *testing.T) {
	for name, end := range map[string]string{"no newline": "", "one": "\n", "several": "\n\n\n", "CRLF": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			f, d := newFakeKV(t)
			req := testDelivery(t, uuid.New(), 1)
			want := req.Certificate
			withEnd := func(b []byte) []byte { return append([]byte(strings.TrimSpace(string(b))), end...) }
			req.Certificate.CertificatePEM = withEnd(want.CertificatePEM)
			req.Certificate.ChainPEM = withEnd(want.ChainPEM)
			req.Certificate.PrivateKeyPEM = withEnd(want.PrivateKeyPEM)

			// An entry written before the fields were normalised.
			old := map[string]any{
				"certificate": string(req.Certificate.CertificatePEM), "chain": string(req.Certificate.ChainPEM),
				"private_key": string(req.Certificate.PrivateKeyPEM), "names": req.Names,
				"fullchain": string(req.Certificate.CertificatePEM) + "\n" + string(req.Certificate.ChainPEM),
				"not_after": req.NotAfter.Format(time.RFC3339), "fingerprint": req.Fingerprint,
				"certificate_id": req.CertificateID.String(), "version_id": req.VersionID.String(), "sequence": 1,
			}
			f.put("certs/app", old)
			wantState(t, d, req.Fingerprint, "1") // not drift
			for range 3 {
				mustDeliver(t, d, req, "2") // rewritten once
			}
			wantState(t, d, req.Fingerprint, "2")

			e := f.entry("certs/app")
			cert, chain, key := string(want.CertificatePEM), string(want.ChainPEM), string(want.PrivateKeyPEM)
			if e["certificate"] != cert || e["chain"] != chain || e["private_key"] != key || e["fullchain"] != cert+chain {
				t.Fatal("a field does not end in exactly one newline")
			}
		})
	}
}

// Without a usable sequence the entry could be the newer one, so only its own version may replace it.
func TestVaultKV_UnclearOrder(t *testing.T) {
	for name, sequence := range map[string]any{
		"missing": nil, "zero": 0, "negative": -1, "text": "1", "fraction": 1.5, "too large": 1e30, "same as ours": 2,
	} {
		f, d := newFakeKV(t)
		v1, v2 := testDelivery(t, uuid.New(), 1), testDelivery(t, uuid.New(), 2)
		v2.CertificateID = v1.CertificateID
		mustDeliver(t, d, v1, "1")
		changed := f.entry("certs/app")
		changed["sequence"] = sequence
		f.put("certs/app", changed)
		_, err := d.Deliver(context.Background(), v2)
		if !errors.Is(err, port.ErrRejected) || errors.Is(err, ErrSuperseded) || !strings.Contains(err.Error(), v1.VersionID.String()) {
			t.Errorf("%s: got %v", name, err)
		}
		mustDeliver(t, d, v1, "3")
		mustDeliver(t, d, v2, "4")
	}
}

func TestVaultKV_DeletedEntry(t *testing.T) {
	f, d := newFakeKV(t)
	req := testDelivery(t, uuid.New(), 1)
	mustDeliver(t, d, req, "1")
	f.secrets["certs/app"].deleted = true
	wantState(t, d, "", "")
	mustDeliver(t, d, req, "2")
}

func TestVaultKV_WriteConflict(t *testing.T) {
	f, d := newFakeKV(t)
	req := testDelivery(t, uuid.New(), 1)
	mustDeliver(t, d, req, "1")
	next := testDelivery(t, req.CertificateID, 2)

	// Another writer changes the entry once: read again and succeed.
	calls := 0
	f.beforeWrite = func() {
		if calls++; calls == 1 {
			f.secrets["certs/app"].version++
		}
	}
	mustDeliver(t, d, next, "3")

	// It never stops: give up, but let the caller retry later.
	f.beforeWrite = func() { f.secrets["certs/app"].version++ }
	_, err := d.Deliver(context.Background(), testDelivery(t, req.CertificateID, 3))
	if err == nil || errors.Is(err, port.ErrRejected) {
		t.Fatalf("got %v, want a retryable error", err)
	}
}

func TestVaultKV_ConcurrentVersions(t *testing.T) {
	f, d := newFakeKV(t)
	id := uuid.New()
	older, newer := testDelivery(t, id, 1), testDelivery(t, id, 2)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := d.Deliver(context.Background(), newer); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := d.Deliver(context.Background(), older); err != nil && !errors.Is(err, ErrSuperseded) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := f.entry("certs/app")["version_id"]; got != newer.VersionID.String() {
		t.Fatal("the older version won")
	}
	if f.writes > 2 {
		t.Fatalf("%d writes for two versions", f.writes)
	}
}

func TestVaultKV_WrongMount(t *testing.T) {
	for name, mount := range map[string]map[string]any{
		"version 1":    {"path": "kv/", "type": "kv", "options": map[string]string{}},
		"other engine": {"path": "kv/", "type": "pki"},
		"shorter path": {"path": "k/", "type": "kv", "options": map[string]string{"version": "2"}},
	} {
		f, d := newFakeKV(t)
		f.mount = mount
		if _, err := d.Deliver(context.Background(), testDelivery(t, uuid.New(), 1)); !errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: deliver got %v", name, err)
		}
		if _, err := d.Inspect(context.Background(), "certs/app"); !errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: inspect got %v", name, err)
		}
		if f.writes != 0 {
			t.Errorf("%s: %d writes", name, f.writes)
		}
	}
	for _, mount := range []string{"", "/", "a//b", "../kv", "a b"} {
		if _, err := NewVaultKV(nil, mount); err == nil {
			t.Errorf("mount %q accepted", mount)
		}
	}
}

func TestVaultKV_BadRequest(t *testing.T) {
	f, d := newFakeKV(t)
	other := testDelivery(t, uuid.New(), 1)
	for name, change := range map[string]func(*port.DeliveryRequest){
		"traversal":         func(r *port.DeliveryRequest) { r.Path = "certs/../other" },
		"empty path":        func(r *port.DeliveryRequest) { r.Path = "" },
		"no certificate":    func(r *port.DeliveryRequest) { r.Certificate.CertificatePEM = nil },
		"wrong fingerprint": func(r *port.DeliveryRequest) { r.Fingerprint = other.Fingerprint },
		"wrong key":         func(r *port.DeliveryRequest) { r.Certificate.PrivateKeyPEM = other.Certificate.PrivateKeyPEM },
		"no sequence":       func(r *port.DeliveryRequest) { r.Sequence = 0 },
		"no version":        func(r *port.DeliveryRequest) { r.VersionID = uuid.Nil },
	} {
		req := testDelivery(t, uuid.New(), 1)
		change(&req)
		_, err := d.Deliver(context.Background(), req)
		if !errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: got %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: PEM in error", name)
		}
	}
	if f.writes != 0 {
		t.Fatalf("%d writes", f.writes)
	}
}

func TestVaultKV_NoPrivateKey(t *testing.T) {
	_, d := newFakeKV(t)
	req := testDelivery(t, uuid.New(), 1)
	req.Certificate.PrivateKeyPEM = nil
	req.Certificate.ChainPEM = nil
	mustDeliver(t, d, req, "1")
	wantState(t, d, req.Fingerprint, "1")
}

func TestVaultKV_ServerErrors(t *testing.T) {
	for _, tc := range []struct {
		status   int
		rejected bool
	}{{403, true}, {429, false}, {500, false}, {503, false}} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			f, d := newFakeKV(t)
			f.noMountList = method == http.MethodGet
			req := testDelivery(t, uuid.New(), 1)
			f.fail = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != method || !strings.HasPrefix(r.URL.Path, "/v1/kv/") {
					return false
				}
				// Repeats the request body, which holds the private key.
				body, _ := io.ReadAll(r.Body)
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{string(body)}})
				return true
			}
			_, err := d.Deliver(context.Background(), req)
			if err == nil || errors.Is(err, port.ErrRejected) != tc.rejected {
				t.Errorf("%s %d: got %v, want rejected=%v", method, tc.status, err, tc.rejected)
			}
			if err != nil && strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("%s %d: key in error", method, tc.status)
			}
		}
	}
}
