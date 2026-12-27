//go:build integration

package integrationtests

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/storage"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

func vaultAddress() string {
	if a := os.Getenv("VAULT_ADDR"); a != "" {
		return a
	}
	return "http://127.0.0.1:8200"
}

// newVaultAdmin returns a client with the root token of the Vault (or OpenBao) dev server.
func newVaultAdmin(t *testing.T) *vaultclient.Client {
	t.Helper()
	RequireTCP(t, "tcp", strings.TrimPrefix(strings.TrimPrefix(vaultAddress(), "http://"), "https://"))
	token := os.Getenv("VAULT_TOKEN")
	if token == "" {
		token = "integration"
	}
	c, err := vaultclient.New(vaultclient.Config{Address: vaultAddress(), AllowHTTP: true, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func vaultDo(t *testing.T, c *vaultclient.Client, method, path string, body, out any) {
	t.Helper()
	if err := c.Do(context.Background(), method, path, body, out); err != nil {
		t.Fatal(err)
	}
}

// enableVault mounts a secrets engine or auth method ("mounts" or "auth") for the test's duration.
func enableVault(t *testing.T, admin *vaultclient.Client, kind, name string, body map[string]any) string {
	t.Helper()
	name += "-" + uuid.NewString()[:8]
	vaultDo(t, admin, http.MethodPost, "sys/"+kind+"/"+name, body, nil)
	t.Cleanup(func() {
		if err := admin.Do(context.Background(), http.MethodDelete, "sys/"+kind+"/"+name, nil, nil); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return name
}

func newKVMount(t *testing.T, admin *vaultclient.Client, version string) string {
	t.Helper()
	return enableVault(t, admin, "mounts", "kv", map[string]any{"type": "kv", "options": map[string]string{"version": version}})
}

// documentedPolicy returns the policy in docs/vault.md, with the test's mount in place of "secret".
func documentedPolicy(t *testing.T, mount string) string {
	t.Helper()
	doc, err := os.ReadFile("../../docs/vault.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)Save this as `cert-herder.hcl`:\n\n```hcl\n(.*?)```").FindSubmatch(doc)
	if m == nil {
		t.Fatal("no policy in docs/vault.md")
	}
	return strings.ReplaceAll(string(m[1]), `"secret/`, `"`+mount+"/")
}

type vaultRole struct {
	admin    *vaultclient.Client
	auth     string
	client   *vaultclient.Client
	secretID string
}

func (r vaultRole) id(t *testing.T) string {
	t.Helper()
	var id struct {
		RoleID string `json:"role_id"`
	}
	vaultDo(t, r.admin, http.MethodGet, "auth/"+r.auth+"/role/cert-herder/role-id", nil, &id)
	return id.RoleID
}

// connect returns a new client that logs in with secretID.
func (r vaultRole) connect(t *testing.T, secretID string) *vaultclient.Client {
	t.Helper()
	c, err := vaultclient.New(vaultclient.Config{
		Address: vaultAddress(), AllowHTTP: true,
		AppRole: &vaultclient.AppRole{Mount: r.auth, RoleID: r.id(t), SecretID: secretID},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (r vaultRole) newSecretID(t *testing.T) string {
	t.Helper()
	var id struct {
		SecretID string `json:"secret_id"`
	}
	vaultDo(t, r.admin, http.MethodPost, "auth/"+r.auth+"/role/cert-herder/secret-id", struct{}{}, &id)
	return id.SecretID
}

// newVaultRole creates an AppRole with the documented policy and a client that uses it.
func newVaultRole(t *testing.T, admin *vaultclient.Client, mount string, settings map[string]any) vaultRole {
	t.Helper()
	auth := enableVault(t, admin, "auth", "approle", map[string]any{"type": "approle"})
	policy := "sys/policies/acl/" + auth
	vaultDo(t, admin, http.MethodPut, policy, map[string]string{"policy": documentedPolicy(t, mount)}, nil)
	t.Cleanup(func() { _ = admin.Do(context.Background(), http.MethodDelete, policy, nil, nil) })

	role := "auth/" + auth + "/role/cert-herder"
	body := map[string]any{"token_policies": auth}
	for k, v := range settings {
		body[k] = v
	}
	vaultDo(t, admin, http.MethodPost, role, body, nil)
	r := vaultRole{admin: admin, auth: auth}
	r.secretID = r.newSecretID(t)
	r.client = r.connect(t, r.secretID)
	return r
}

// tokenCount says how many logins the role has live tokens for.
func (r vaultRole) tokenCount(t *testing.T) int {
	t.Helper()
	var list struct{ Keys []string }
	vaultDo(t, r.admin, "LIST", "auth/token/accessors", nil, &list)
	n := 0
	for _, accessor := range list.Keys {
		var info struct{ Path string }
		err := r.admin.Do(context.Background(), http.MethodPost, "auth/token/lookup-accessor", map[string]string{"accessor": accessor}, &info)
		if err == nil && info.Path == "auth/"+r.auth+"/login" {
			n++
		}
	}
	return n
}

func (r vaultRole) revokeTokens(t *testing.T) {
	t.Helper()
	vaultDo(t, r.admin, http.MethodPost, "sys/leases/revoke-prefix/auth/"+r.auth+"/login", struct{}{}, nil)
}

func newKVDestination(t *testing.T, c *vaultclient.Client, mount string) *storage.VaultKV {
	t.Helper()
	d, err := storage.NewVaultKV(c, mount)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func vaultDelivery(t *testing.T, certificateID uuid.UUID, path string, sequence int64) port.DeliveryRequest {
	t.Helper()
	// Later versions have earlier dates, to show that dates do not decide.
	notBefore := time.Now().Truncate(time.Second).Add(-time.Duration(sequence) * time.Minute)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(notBefore.UnixNano()), DNSNames: []string{"app.example.com"},
		NotBefore: notBefore, NotAfter: notBefore.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return port.DeliveryRequest{
		Path: path, CertificateID: certificateID, VersionID: uuid.New(), Sequence: sequence,
		Names: tpl.DNSNames, NotAfter: tpl.NotAfter, Fingerprint: hex.EncodeToString(sum[:]),
		Certificate: port.StoredCertificate{
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
}

func deliverToVault(t *testing.T, d *storage.VaultKV, req port.DeliveryRequest, revision string) {
	t.Helper()
	got, err := d.Deliver(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	got.Written = false
	want := port.DeliveryState{Fingerprint: req.Fingerprint, Revision: revision}
	if got != want {
		t.Fatalf("deliver: got %+v, want %+v", got, want)
	}
	if got, err = d.Inspect(context.Background(), req.Path); err != nil || got != want {
		t.Fatalf("inspect: got %+v, %v; want %+v", got, err, want)
	}
}

func TestIntegration_VaultKV_DocumentedPolicyIsEnough(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	role := newVaultRole(t, admin, mount, map[string]any{"token_ttl": "1h"})
	d := newKVDestination(t, role.client, mount)
	ctx := context.Background()
	const path = "certs/web-team/app"

	id := uuid.New()
	v1, v2 := vaultDelivery(t, id, path, 1), vaultDelivery(t, id, path, 2)
	deliverToVault(t, d, v1, "1")
	deliverToVault(t, d, v1, "1")
	deliverToVault(t, d, v2, "2")
	if _, err := d.Deliver(ctx, v1); !errors.Is(err, storage.ErrSuperseded) {
		t.Fatalf("older version: got %v", err)
	}

	// Deleted, then destroyed.
	vaultDo(t, admin, http.MethodDelete, mount+"/data/"+path, nil, nil)
	if got, err := d.Inspect(ctx, path); err != nil || got != (port.DeliveryState{}) {
		t.Fatalf("deleted entry: got %+v, %v", got, err)
	}
	deliverToVault(t, d, v2, "3")
	vaultDo(t, admin, http.MethodPut, mount+"/destroy/"+path, map[string]any{"versions": []int{3}}, nil)
	deliverToVault(t, d, v2, "4")

	// Someone else's entry, and a place outside the policy.
	vaultDo(t, admin, http.MethodPost, mount+"/data/certs/theirs", map[string]any{"data": map[string]string{"a": "b"}}, nil)
	for _, p := range []string{"certs/theirs", "elsewhere/app"} {
		if _, err := d.Deliver(ctx, vaultDelivery(t, id, p, 2)); !errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: got %v, want rejected", p, err)
		}
	}
	if n := role.tokenCount(t); n != 1 {
		t.Errorf("%d logins, want 1", n)
	}
}

func TestIntegration_VaultKV_WrongMount(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	v1 := newKVMount(t, admin, "1")
	for _, mount := range []string{v1, "no-such-mount"} {
		role := newVaultRole(t, admin, mount, nil)
		d := newKVDestination(t, role.client, mount)
		_, err := d.Deliver(context.Background(), vaultDelivery(t, uuid.New(), "certs/app", 1))
		if !errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: got %v, want rejected", mount, err)
		}
	}
	err := admin.Do(context.Background(), http.MethodGet, v1+"/data/certs/app", nil, nil)
	var ve *vaultclient.Error
	if !errors.As(err, &ve) || ve.Status != http.StatusNotFound {
		t.Fatalf("something was written to the version 1 mount: %v", err)
	}
}

func TestIntegration_VaultKV_Concurrent(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	role := newVaultRole(t, admin, mount, nil)
	d := newKVDestination(t, role.client, mount)
	id := uuid.New()
	older, newer := vaultDelivery(t, id, "certs/app", 1), vaultDelivery(t, id, "certs/app", 2)
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			if _, err := d.Deliver(context.Background(), newer); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := d.Deliver(context.Background(), older); err != nil && !errors.Is(err, storage.ErrSuperseded) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := d.Inspect(context.Background(), "certs/app")
	if err != nil || got.Fingerprint != newer.Fingerprint || got.Revision > "2" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if n := role.tokenCount(t); n != 1 {
		t.Errorf("%d logins, want 1", n)
	}
}

func TestIntegration_VaultClient_TokenLifecycle(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	for name, settings := range map[string]map[string]any{
		"expiry and max TTL": {"token_ttl": "2s", "token_max_ttl": "5s"},
		"not renewable":      {"token_ttl": "2s", "token_type": "batch"},
		"no default policy":  {"token_ttl": "2s", "token_max_ttl": "5s", "token_no_default_policy": true},
		"few uses":           {"token_num_uses": 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newKVDestination(t, newVaultRole(t, admin, mount, settings).client, mount)
			for deadline := time.Now().Add(9 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
				if _, err := d.Inspect(context.Background(), "certs/x"); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(3 * time.Second) // unused until the token has expired
			if _, err := d.Inspect(context.Background(), "certs/x"); err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, settings := range map[string]map[string]any{
		"revoked":                    {"token_ttl": "1h"},
		"revoked, no default policy": {"token_ttl": "1h", "token_no_default_policy": true},
	} {
		t.Run(name, func(t *testing.T) {
			role := newVaultRole(t, admin, mount, settings)
			d := newKVDestination(t, role.client, mount)
			req := vaultDelivery(t, uuid.New(), "certs/"+uuid.NewString(), 1)
			deliverToVault(t, d, req, "1")
			role.revokeTokens(t)
			deliverToVault(t, d, req, "1")
			if n := role.tokenCount(t); n != 1 {
				t.Errorf("%d live tokens, want 1", n)
			}
		})
	}
}

func TestIntegration_VaultClient_SecretIDIsReplaced(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	role := newVaultRole(t, admin, mount, map[string]any{"token_ttl": "1h"})
	// Destroyed, not expired: Vault 1.15 still accepts an expired one for a while.
	vaultDo(t, admin, http.MethodPost, "auth/"+role.auth+"/role/cert-herder/secret-id/destroy", map[string]string{"secret_id": role.secretID}, nil)

	req := vaultDelivery(t, uuid.New(), "certs/app", 1)
	d := newKVDestination(t, role.client, mount)
	for range 10 { // more than Vault allows before it locks the role out
		_, err := d.Deliver(context.Background(), req)
		if !errors.Is(err, vaultclient.ErrLogin) || errors.Is(err, port.ErrRejected) || strings.Contains(err.Error(), role.secretID) {
			t.Fatalf("got %v, want a retryable login error", err)
		}
	}
	deliverToVault(t, newKVDestination(t, role.connect(t, role.newSecretID(t)), mount), req, "1")
}

// Without the default policy a token may not look itself up, which must not look like a refused login.
func TestIntegration_VaultClient_RestrictedStaticToken(t *testing.T) {
	SkipUnlessEnabled(t)
	admin := newVaultAdmin(t)
	mount := newKVMount(t, admin, "2")
	role := newVaultRole(t, admin, mount, map[string]any{"token_no_default_policy": true})
	var token struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		}
	}
	vaultJSON(t, vaultAddress(), http.MethodPost, "auth/"+role.auth+"/login", "", map[string]string{"role_id": role.id(t), "secret_id": role.secretID}, &token)
	c, err := vaultclient.New(vaultclient.Config{Address: vaultAddress(), AllowHTTP: true, Token: token.Auth.ClientToken})
	if err != nil {
		t.Fatal(err)
	}
	d := newKVDestination(t, c, mount)
	deliverToVault(t, d, vaultDelivery(t, uuid.New(), "certs/app", 1), "1")
	if _, err := d.Deliver(context.Background(), vaultDelivery(t, uuid.New(), "elsewhere/app", 1)); !errors.Is(err, port.ErrRejected) || errors.Is(err, vaultclient.ErrLogin) {
		t.Errorf("denied by policy: %v", err)
	}
	role.revokeTokens(t)
	if _, err := d.Inspect(context.Background(), "certs/app"); !errors.Is(err, vaultclient.ErrLogin) || errors.Is(err, port.ErrRejected) {
		t.Errorf("revoked: %v", err)
	}
}

func TestIntegration_VaultClient_InvalidStaticToken(t *testing.T) {
	SkipUnlessEnabled(t)
	newVaultAdmin(t)
	c, err := vaultclient.New(vaultclient.Config{Address: vaultAddress(), AllowHTTP: true, Token: "no-such-token"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(context.Background(), http.MethodGet, "secret/data/x", nil, nil)
	if !errors.Is(err, vaultclient.ErrLogin) || errors.Is(err, port.ErrRejected) {
		t.Fatalf("got %v, want a retryable login error", err)
	}
}

// TestIntegration_VaultClient_Sealed needs a second, sealed server; the dev server cannot be
// sealed without breaking the other tests.
func TestIntegration_VaultClient_Sealed(t *testing.T) {
	SkipUnlessEnabled(t)
	const env = "CERT_HERDER_INTEGRATION_SEALED_VAULT_ADDR"
	SkipUnlessEnv(t, env)
	for name, cfg := range map[string]vaultclient.Config{
		"token":   {Token: "integration"},
		"approle": {AppRole: &vaultclient.AppRole{RoleID: "r", SecretID: "s"}},
	} {
		cfg.Address, cfg.AllowHTTP = os.Getenv(env), true
		c, err := vaultclient.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Do(context.Background(), http.MethodGet, "secret/data/x", nil, nil)
		var ve *vaultclient.Error
		if !errors.As(err, &ve) || ve.Status != http.StatusServiceUnavailable || errors.Is(err, port.ErrRejected) {
			t.Errorf("%s: got %v, want a retryable 503", name, err)
		}
	}
}
