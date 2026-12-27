//go:build integration

package integrationtests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/jobs"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/service/delivery"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// vaultJSON calls Vault without a client, for answers that have no "data".
func vaultJSON(t *testing.T, address, method, path, token string, body, out any) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, address+"/v1/"+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode > 299 {
		t.Fatalf("%s %s: %d %v", method, path, res.StatusCode, err)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
}

// laterClock and laterJobs make waiting jobs run without waiting.
type laterClock struct{ ahead atomic.Int64 }

func (c *laterClock) Now() time.Time { return time.Now().Add(time.Duration(c.ahead.Load())) }

type laterJobs struct {
	port.JobRunner
	clock *laterClock
}

func (l laterJobs) shift(at time.Time) time.Time { return at.Add(time.Duration(l.clock.ahead.Load())) }

func (l laterJobs) ClaimJob(ctx context.Context, c port.JobClaim) (*domain.Job, error) {
	c.Now, c.Until = l.shift(c.Now), l.shift(c.Until)
	return l.JobRunner.ClaimJob(ctx, c)
}

func (l laterJobs) ExtendJob(ctx context.Context, j *domain.Job, until time.Time) (bool, error) {
	return l.JobRunner.ExtendJob(ctx, j, l.shift(until))
}

func (l laterJobs) ReleaseJob(ctx context.Context, j *domain.Job) (bool, error) {
	if j.FinishedAt != nil {
		at := l.shift(*j.FinishedAt)
		j.FinishedAt = &at
	}
	return l.JobRunner.ReleaseJob(ctx, j)
}

type deliveryFixture struct {
	t     *testing.T
	clock *laterClock
	store port.TenantStore
	svc   *delivery.Service
	wake  func()
	admin *vaultclient.Client
	mount string
	dest  *domain.Destination
}

// newDeliveryFixture runs the delivery service with a destination at address.
func newDeliveryFixture(t *testing.T, admin *vaultclient.Client, address, mount string, auth domain.VaultAuth, secrets domain.Secrets) *deliveryFixture {
	t.Helper()
	db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st, clk := sqlstore.New(db, "sqlite"), &laterClock{}
	f := &deliveryFixture{t: t, clock: clk, store: st.Tenant(domain.DefaultTenant), admin: admin, mount: mount}
	f.dest = &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Secrets: secrets}
	cfg := domain.VaultKVConfig{Address: address, Mount: mount, PathTemplate: "certs/{name}", Auth: auth}
	if err := f.dest.ValidateVaultKV(cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CreateDestination(t.Context(), f.dest); err != nil {
		t.Fatal(err)
	}
	f.svc = delivery.New(st, &audit.Logger{Repo: st}, clk, true)
	w := jobs.NewWorker(laterJobs{st, clk}, f.svc.JobHandlers())
	w.Held = f.svc.Held
	f.svc.Wake, f.wake = w.Wake, w.Wake
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { w.Run(ctx) })
	wg.Go(func() { f.svc.Run(ctx) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	return f
}

func (f *deliveryFixture) certificate(name string) *domain.Certificate {
	f.t.Helper()
	c := &domain.Certificate{
		Name: name, ProviderKind: domain.ProviderKindManual, Domains: []string{"app.example.com"}, Status: domain.StatusIssued,
		Destinations: []domain.CertificateDestination{{ID: f.dest.ID, Path: "certs/" + name}},
	}
	if err := f.store.CreateCertificate(f.t.Context(), c); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *deliveryFixture) renew(c *domain.Certificate) *domain.CertificateVersion {
	f.t.Helper()
	made := vaultDelivery(f.t, c.ID, "", 1)
	v := &domain.CertificateVersion{
		CertificateID: c.ID, NotBefore: time.Now(), NotAfter: made.NotAfter, LeafPEM: made.Certificate.CertificatePEM, PrivateKeyPEM: made.Certificate.PrivateKeyPEM,
	}
	if err := f.store.InsertCertificateVersion(f.t.Context(), v); err != nil {
		f.t.Fatal(err)
	}
	if err := f.svc.VersionStored(f.t.Context(), domain.DefaultTenant, c.ID); err != nil {
		f.t.Fatal(err)
	}
	return v
}

// later lets time pass.
func (f *deliveryFixture) later(d time.Duration) {
	f.clock.ahead.Add(int64(d))
	f.svc.DestinationChanged()
	f.wake()
}

// want waits for the state of the certificate's current version.
func (f *deliveryFixture) want(c *domain.Certificate, state domain.DeliveryState, text string) {
	f.t.Helper()
	var got delivery.Status
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		list, err := delivery.List(f.t.Context(), f.store, c.ID, f.clock.Now())
		if err != nil {
			f.t.Fatal(err)
		}
		got = list[0]
		if got.State == state && (text == "") == (got.LastError == "") && strings.Contains(got.LastError, text) {
			return
		}
	}
	f.t.Fatalf("got %s %q, want %s %q", got.State, got.LastError, state, text)
}

func (f *deliveryFixture) wantInVault(c *domain.Certificate, v *domain.CertificateVersion) {
	f.t.Helper()
	var out struct {
		Data struct {
			VersionID   string `json:"version_id"`
			Fingerprint string `json:"fingerprint"`
			PrivateKey  string `json:"private_key"`
			Names       []string
		} `json:"data"`
	}
	vaultDo(f.t, f.admin, http.MethodGet, f.mount+"/data/certs/"+c.Name, nil, &out)
	if out.Data.VersionID != v.ID.String() || out.Data.Fingerprint != v.Fingerprint || !strings.Contains(out.Data.PrivateKey, "PRIVATE KEY") || len(out.Data.Names) != 1 {
		f.t.Fatalf("Vault holds version %s, want %s", out.Data.VersionID, v.ID)
	}
}

func TestIntegration_Delivery(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	role := newVaultRole(t, admin, mount, map[string]any{"token_ttl": "1h"})

	// The server can be stopped without stopping it for the other tests.
	target, err := url.Parse(vaultAddress())
	if err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Bool
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stopped.Load() {
			panic(http.ErrAbortHandler) // drops the connection
		}
		proxy.ServeHTTP(w, r)
	}))
	defer srv.Close()

	f := newDeliveryFixture(t, admin, srv.URL, mount, domain.VaultAuth{Method: "approle", Mount: role.auth, RoleID: role.id(t)},
		domain.Secrets{domain.SecretVaultSecretID: role.secretID})
	app := f.certificate("app")
	v := f.renew(app)
	f.want(app, domain.DeliveryDelivered, "")
	f.wantInVault(app, v)
	v = f.renew(app)
	f.want(app, domain.DeliveryDelivered, "")
	f.wantInVault(app, v)

	vaultDo(t, admin, http.MethodDelete, mount+"/data/certs/app", nil, nil)
	f.later(7 * time.Hour)
	f.want(app, domain.DeliveryDelivered, "written again")
	f.wantInVault(app, v)

	policy := "sys/policies/acl/" + role.auth
	vaultDo(t, admin, http.MethodPut, policy, map[string]string{"policy": `path "none" { capabilities = ["read"] }`}, nil)
	refused := f.renew(app)
	f.want(app, domain.DeliveryFailed, "status 403")
	f.wantInVault(app, v)
	vaultDo(t, admin, http.MethodPut, policy, map[string]string{"policy": documentedPolicy(t, mount)}, nil)
	if err := f.svc.DeliverNow(t.Context(), domain.DefaultTenant, app.ID); err != nil {
		t.Fatal(err)
	}
	f.want(app, domain.DeliveryDelivered, "")
	f.wantInVault(app, refused)
	if n := role.tokenCount(t); n != 2 { // one more after seven idle hours, and none because of the denial
		t.Errorf("%d logins, want 2", n)
	}

	stopped.Store(true)
	v = f.renew(app)
	f.want(app, domain.DeliveryPending, "vault request")
	f.later(2 * time.Minute)
	stopped.Store(false)
	f.later(5 * time.Minute)
	f.want(app, domain.DeliveryDelivered, "")
	f.wantInVault(app, v)

	// The secret ID is destroyed. Many certificates must not lock the role out.
	vaultDo(t, admin, http.MethodPost, "auth/"+role.auth+"/role/cert-herder/secret-id/destroy", map[string]string{"secret_id": role.secretID}, nil)
	role.revokeTokens(t)
	var certs []*domain.Certificate
	var versions []*domain.CertificateVersion
	for range 12 {
		c := f.certificate(uuid.NewString()[:8])
		certs, versions = append(certs, c), append(versions, f.renew(c))
	}
	for _, c := range certs {
		f.want(c, domain.DeliveryPending, "vault login failed")
	}
	f.dest.Secrets = domain.Secrets{domain.SecretVaultSecretID: role.newSecretID(t)}
	if err := f.store.UpdateDestination(t.Context(), f.dest); err != nil {
		t.Fatal(err)
	}
	f.svc.DestinationChanged()
	for i, c := range certs {
		f.want(c, domain.DeliveryDelivered, "")
		f.wantInVault(c, versions[i])
	}

	// Three destinations share the role, and all get wrong secrets, one after another. Vault would lock the
	// role after five refusals, and then refuse the right secret too.
	first := *f.dest
	dests := []*domain.Destination{&first}
	shared := []*domain.Certificate{certs[0]}
	for _, name := range []string{"two", "three"} {
		d := &domain.Destination{Name: name, Type: first.Type, Config: first.Config, Secrets: domain.Secrets{domain.SecretVaultSecretID: "wrong"}}
		if err := f.store.CreateDestination(t.Context(), d); err != nil {
			t.Fatal(err)
		}
		f.dest = d
		c := f.certificate(name)
		dests, shared = append(dests, d), append(shared, c)
		f.renew(c)
		f.want(c, domain.DeliveryPending, "vault login failed")
	}
	set := func(secret func() string) {
		t.Helper()
		for _, d := range dests {
			d.Secrets = domain.Secrets{domain.SecretVaultSecretID: secret()}
			if err := f.store.UpdateDestination(t.Context(), d); err != nil {
				t.Fatal(err)
			}
			f.svc.DestinationChanged()
		}
	}
	role.revokeTokens(t)
	for range 3 {
		set(uuid.NewString)
		time.Sleep(500 * time.Millisecond)
	}
	for _, c := range shared[1:] {
		f.want(c, domain.DeliveryPending, "vault login failed")
	}
	right := role.newSecretID(t)
	set(func() string { return right })
	f.later(17 * time.Minute)
	for _, c := range shared[1:] {
		f.want(c, domain.DeliveryDelivered, "")
	}
}

// TestIntegration_Delivery_SealedVault needs a server that has never been initialised, and leaves it unsealed.
func TestIntegration_Delivery_SealedVault(t *testing.T) {
	SkipUnlessEnabled(t)
	const env = "CERT_HERDER_INTEGRATION_EMPTY_VAULT_ADDR"
	SkipUnlessEnv(t, env)
	address := os.Getenv(env)
	var keys struct {
		Keys      []string `json:"keys"`
		RootToken string   `json:"root_token"`
	}
	vaultJSON(t, address, http.MethodPut, "sys/init", "", map[string]int{"secret_shares": 1, "secret_threshold": 1}, &keys)
	unseal := func() {
		t.Helper()
		vaultJSON(t, address, http.MethodPut, "sys/unseal", "", map[string]string{"key": keys.Keys[0]}, nil)
		for range 100 { // until it is the active server
			if res, err := http.Get(address + "/v1/sys/health"); err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("Vault did not become active")
	}
	unseal()
	admin, err := vaultclient.New(vaultclient.Config{Address: address, AllowHTTP: true, Token: keys.RootToken})
	if err != nil {
		t.Fatal(err)
	}
	vaultDo(t, admin, http.MethodPost, "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	f := newDeliveryFixture(t, admin, address, "kv", domain.VaultAuth{Method: "token"}, domain.Secrets{domain.SecretVaultToken: keys.RootToken})
	app := f.certificate("app")
	f.renew(app)
	f.want(app, domain.DeliveryDelivered, "")

	vaultJSON(t, address, http.MethodPut, "sys/seal", keys.RootToken, struct{}{}, nil)
	v := f.renew(app)
	f.want(app, domain.DeliveryPending, "sealed")
	unseal()
	f.later(2 * time.Minute)
	f.want(app, domain.DeliveryDelivered, "")
	f.wantInVault(app, v)
}
