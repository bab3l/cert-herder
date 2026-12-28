//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/provider/signing"
	"github.com/cert-herder/cert-herder/internal/provider/vaultpki"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/vaultclient"
)

// pkiDoc is the part of docs/vault.md about issuing.
func pkiDoc(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile("../../docs/vault.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(doc), "# Issuing certificates from Vault PKI")
	if !found {
		t.Fatal("no PKI section in docs/vault.md")
	}
	return after
}

// documentedRole returns the settings of a role as the guide writes them.
func documentedRole(t *testing.T, name string) map[string]string {
	t.Helper()
	m := regexp.MustCompile(`(?s)vault write pki_int/roles/` + name + ` \\\n(.*?)` + "\n```").FindStringSubmatch(pkiDoc(t))
	if m == nil {
		t.Fatalf("no role %s in docs/vault.md", name)
	}
	out := map[string]string{}
	for _, f := range strings.Fields(strings.ReplaceAll(m[1], "\\\n", " ")) {
		k, v, _ := strings.Cut(f, "=")
		out[k] = v
	}
	return out
}

type pkiSetup struct {
	admin     *vaultclient.Client
	root, int string // mounts
	roleID    string
	secretID  string
	issuer    *domain.Issuer
	provider  *vaultpki.Provider
	store     port.TenantStore
}

// newPKI sets up a root, an issuing CA, the documented roles and policy, and an AppRole.
func newPKI(t *testing.T) *pkiSetup {
	t.Helper()
	admin := newVaultAdmin(t)
	s := &pkiSetup{admin: admin}
	engine := map[string]any{"type": "pki", "config": map[string]string{"max_lease_ttl": "87600h"}}
	s.root = enableVault(t, admin, "mounts", "pki", engine)
	s.int = enableVault(t, admin, "mounts", "pki_int", engine)
	var root, csr struct {
		Certificate string
		CSR         string
	}
	vaultDo(t, admin, http.MethodPost, s.root+"/root/generate/internal", map[string]string{"common_name": "Example Root", "ttl": "87600h"}, &root)
	vaultDo(t, admin, http.MethodPost, s.int+"/intermediate/generate/internal", map[string]string{"common_name": "Example Issuing CA"}, &csr)
	var signed struct{ Certificate string }
	vaultDo(t, admin, http.MethodPost, s.root+"/root/sign-intermediate", map[string]string{"csr": csr.CSR, "ttl": "43800h"}, &signed)
	vaultDo(t, admin, http.MethodPost, s.int+"/intermediate/set-signed", map[string]string{"certificate": signed.Certificate + "\n" + root.Certificate}, nil)
	for _, name := range []string{"cert-herder-client", "cert-herder-server"} {
		vaultDo(t, admin, http.MethodPost, s.int+"/roles/"+name, documentedRole(t, name), nil)
	}

	m := regexp.MustCompile("(?s)Save this as `cert-herder-pki.hcl`.*?```hcl\n(.*?)```").FindStringSubmatch(pkiDoc(t))
	if m == nil {
		t.Fatal("no policy in docs/vault.md")
	}
	auth := enableVault(t, admin, "auth", "approle", map[string]any{"type": "approle"})
	policy := "sys/policies/acl/" + auth
	vaultDo(t, admin, http.MethodPut, policy, map[string]string{"policy": strings.ReplaceAll(m[1], `"pki_int/`, `"`+s.int+"/")}, nil)
	t.Cleanup(func() { _ = admin.Do(context.Background(), http.MethodDelete, policy, nil, nil) })
	vaultDo(t, admin, http.MethodPost, "auth/"+auth+"/role/cert-herder", map[string]any{"token_policies": auth, "token_ttl": "1h"}, nil)
	var id struct {
		RoleID string `json:"role_id"`
	}
	vaultDo(t, admin, http.MethodGet, "auth/"+auth+"/role/cert-herder/role-id", nil, &id)
	var secret struct {
		SecretID string `json:"secret_id"`
	}
	vaultDo(t, admin, http.MethodPost, "auth/"+auth+"/role/cert-herder/secret-id", struct{}{}, &secret)
	s.roleID, s.secretID = id.RoleID, secret.SecretID

	db, err := sqlstore.Open("sqlite", "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	s.store = sqlstore.New(db, "sqlite").Tenant(domain.DefaultTenant)
	s.provider = vaultpki.New(time.Now, nil, true)
	s.issuer = &domain.Issuer{Name: "vault", Type: domain.IssuerVaultPKI, Secrets: domain.Secrets{domain.SecretVaultSecretID: s.secretID}}
	if err := s.issuer.ValidateVaultPKI(domain.VaultPKIConfig{
		Address: vaultAddress(), Mount: s.int, Role: "cert-herder-client",
		Auth: domain.VaultAuth{Method: "approle", Mount: auth, RoleID: s.roleID},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.store.CreateIssuer(t.Context(), s.issuer); err != nil {
		t.Fatal(err)
	}
	return s
}

// signer returns the signer of the issuer with the given role.
func (s *pkiSetup) signer(t *testing.T, role string) port.Signer {
	t.Helper()
	c, err := s.issuer.VaultPKIConfig()
	if err != nil {
		t.Fatal(err)
	}
	c.Role = role
	i := *s.issuer
	if err := i.ValidateVaultPKI(c, true); err != nil {
		t.Fatal(err)
	}
	signer, err := s.provider.Signer(t.Context(), s.store, &i)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func issueFromVault(t *testing.T, signer port.Signer, usage domain.Usage, lifetime time.Duration, names ...string) (*x509.Certificate, *port.IssuedCertificate, error) {
	t.Helper()
	i := &signing.Issuer{Signer: signer, Usage: usage, Lifetime: lifetime}
	out, err := i.Issue(t.Context(), &domain.Certificate{ID: uuid.New(), Domains: names})
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(out.CertificatePEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, out, nil
}

func TestIntegration_VaultPKI(t *testing.T) {
	SkipUnlessEnabled(t)
	s := newPKI(t)
	bundle, err := s.signer(t, "cert-herder-client").TrustBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	first, rest := pem.Decode(bundle)
	root, err := x509.ParseCertificate(first.Bytes)
	if err != nil || root.Subject.CommonName != "Example Root" || strings.Count(string(rest), "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("trust bundle: %v, %s", err, bundle)
	}
	roots.AddCert(root)

	long := strings.Repeat("a", 60) + ".checks.internal"
	for _, c := range []struct {
		role  string
		usage domain.Usage
		eku   x509.ExtKeyUsage
		names []string
	}{
		{"cert-herder-client", domain.UsageClient, x509.ExtKeyUsageClientAuth, []string{"icinga-1.checks.internal"}},
		{"cert-herder-client", domain.UsageClient, x509.ExtKeyUsageClientAuth, []string{long}},
		{"cert-herder-server", domain.UsageServer, x509.ExtKeyUsageServerAuth, []string{"example.com", "www.example.com", "10.0.0.1"}},
	} {
		leaf, out, err := issueFromVault(t, s.signer(t, c.role), c.usage, 2*time.Hour, c.names...)
		if err != nil {
			t.Fatal(c.names, err)
		}
		intermediates := x509.NewCertPool()
		if !intermediates.AppendCertsFromPEM(out.ChainPEM) || strings.Count(string(out.ChainPEM), "BEGIN") != 1 {
			t.Fatalf("chain: %s", out.ChainPEM)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{c.eku}}); err != nil {
			t.Fatal(c.names, err)
		}
		for _, n := range c.names {
			if err := leaf.VerifyHostname(n); err != nil {
				t.Error(err)
			}
		}
		if d := time.Until(leaf.NotAfter); d > 2*time.Hour || d < 2*time.Hour-time.Minute {
			t.Errorf("lifetime %s", d)
		}
		if err := s.signer(t, c.role).Revoke(t.Context(), out.CertificatePEM, domain.RevokedKeyCompromise); err != nil {
			t.Fatal(err)
		}
		if err := s.signer(t, c.role).Revoke(t.Context(), out.CertificatePEM, domain.RevokedUnspecified); err != nil {
			t.Fatal("twice:", err)
		}
		var state struct {
			RevocationTime int64 `json:"revocation_time"`
		}
		var serial []string
		for _, b := range leaf.SerialNumber.Bytes() {
			serial = append(serial, fmt.Sprintf("%02x", b))
		}
		vaultDo(t, s.admin, http.MethodGet, s.int+"/cert/"+strings.Join(serial, ":"), nil, &state)
		if state.RevocationTime == 0 {
			t.Error("not revoked")
		}
	}

	// Above the role's maximum, Vault shortens the lifetime without an error.
	leaf, _, err := issueFromVault(t, s.signer(t, "cert-herder-client"), domain.UsageClient, 5000*time.Hour, "a.checks.internal")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(leaf.NotAfter); d > 2160*time.Hour {
		t.Errorf("lifetime %s", d)
	}
}

func TestIntegration_VaultPKI_Refusals(t *testing.T) {
	SkipUnlessEnabled(t)
	s := newPKI(t)
	admin := s.admin
	role := func(name string, settings map[string]string) string {
		t.Helper()
		body := documentedRole(t, "cert-herder-client")
		for k, v := range settings {
			body[k] = v
		}
		vaultDo(t, admin, http.MethodPost, s.int+"/roles/"+name, body, nil)
		return name
	}
	// The policy names the documented roles, so these take one of them.
	for _, c := range []struct {
		settings map[string]string
		usage    domain.Usage
		lifetime time.Duration
		names    []string
		want     string
	}{
		{nil, domain.UsageClient, 0, []string{"a.other.test"}, "does not allow a name"},
		{nil, domain.UsageBoth, 0, []string{"a.checks.internal"}, "server_flag=true"},
		{map[string]string{"use_csr_common_name": "true", "use_csr_sans": "true", "allow_any_name": "true"}, domain.UsageClient, 0,
			[]string{"a.checks.internal", "b.checks.internal"}, ""},
		{map[string]string{"key_type": "rsa"}, domain.UsageClient, 0, []string{"a.checks.internal"}, "key_type=any"},
		{map[string]string{"require_cn": "true"}, domain.UsageClient, 0, []string{strings.Repeat("a", 60) + ".checks.internal"}, "require_cn=false"},
		{map[string]string{"max_ttl": "90000h"}, domain.UsageClient, 80000 * time.Hour, []string{"a.checks.internal"}, "renew the CA"},
	} {
		name := role("cert-herder-client", c.settings)
		_, _, err := issueFromVault(t, s.signer(t, name), c.usage, c.lifetime, c.names...)
		var invalid domain.InvalidError
		switch {
		case c.want == "": // the CSR has the same names, so only the common name could differ
			if err != nil {
				t.Log("a role that takes names from the CSR:", err)
			}
		case !errors.As(err, &invalid) || !strings.Contains(err.Error(), c.want):
			t.Errorf("got %v, want %q", err, c.want)
		}
		role("cert-herder-client", nil)
	}

	_, _, err := issueFromVault(t, s.signer(t, "no-such-role"), domain.UsageClient, 0, "a.checks.internal")
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "does not allow update") {
		t.Errorf("outside the policy: %v", err)
	}
	// With a policy for it, a missing role is named.
	vaultDo(t, admin, http.MethodDelete, s.int+"/roles/cert-herder-server", nil, nil)
	_, _, err = issueFromVault(t, s.signer(t, "cert-herder-server"), domain.UsageServer, 0, "example.com")
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), `there is no role "cert-herder-server"`) {
		t.Errorf("got %v", err)
	}
	if err != nil && (strings.Contains(err.Error(), s.secretID) || strings.Contains(err.Error(), "BEGIN")) {
		t.Errorf("a secret in %v", err)
	}
}

func TestIntegration_VaultPKI_SeveralIssuers(t *testing.T) {
	SkipUnlessEnabled(t)
	s := newPKI(t)
	admin := s.admin
	signer := func() port.Signer { return s.signer(t, "cert-herder-client") }
	issue := func() (*x509.Certificate, *port.IssuedCertificate) {
		t.Helper()
		leaf, out, err := issueFromVault(t, signer(), domain.UsageClient, time.Hour, "a.checks.internal")
		if err != nil {
			t.Fatal(err)
		}
		return leaf, out
	}

	// A second intermediate of the same root, and a root of the mount's own.
	var csr struct{ CSR string }
	vaultDo(t, admin, http.MethodPost, s.int+"/intermediate/generate/internal", map[string]string{"common_name": "Second Issuing CA"}, &csr)
	var signed struct{ Certificate string }
	vaultDo(t, admin, http.MethodPost, s.root+"/root/sign-intermediate", map[string]string{"csr": csr.CSR, "ttl": "43800h"}, &signed)
	var imported struct {
		Issuers []string `json:"imported_issuers"`
	}
	vaultDo(t, admin, http.MethodPost, s.int+"/intermediate/set-signed", map[string]string{"certificate": signed.Certificate}, &imported)
	vaultDo(t, admin, http.MethodPost, s.int+"/root/generate/internal", map[string]string{"common_name": "Own Root", "ttl": "87600h"}, nil)
	if len(imported.Issuers) != 1 {
		t.Fatalf("imported %v", imported.Issuers)
	}

	bundle, err := signer().TrustBundle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rest := bundle; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, c.Subject.CommonName)
	}
	// Roots first.
	if len(names) != 4 || !slices.Contains(names[:2], "Example Root") || !slices.Contains(names[:2], "Own Root") ||
		!slices.Contains(names[2:], "Example Issuing CA") || !slices.Contains(names[2:], "Second Issuing CA") {
		t.Errorf("trust bundle: %v", names)
	}

	// Whichever issuer is the default, the chain passes the check.
	for _, want := range []string{"Example Issuing CA", "Second Issuing CA"} {
		leaf, out := issue()
		if leaf.Issuer.CommonName != want || strings.Count(string(out.ChainPEM), "BEGIN") != 1 {
			t.Errorf("signed by %s, chain %s", leaf.Issuer.CommonName, out.ChainPEM)
		}
		vaultDo(t, admin, http.MethodPost, s.int+"/config/issuers", map[string]string{"default": imported.Issuers[0]}, nil)
	}

	// A role with a fixed end takes no lifetime from us.
	role := documentedRole(t, "cert-herder-client")
	role["not_after"] = time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	delete(role, "ttl")
	vaultDo(t, admin, http.MethodPost, s.int+"/roles/cert-herder-client", role, nil)
	_, _, err = issueFromVault(t, signer(), domain.UsageClient, time.Hour, "a.checks.internal")
	var invalid domain.InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "fixed not_after") {
		t.Errorf("got %v", err)
	}
}
