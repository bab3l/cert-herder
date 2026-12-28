package app

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// revokingVault counts how often it is asked to revoke something.
type revokingVault struct {
	url string

	mu     sync.Mutex
	asked  int
	refuse bool
	during func() // called once, while it is asked
}

func newRevokingVault(t *testing.T) *revokingVault {
	v := &revokingVault{}
	v.url = newVaultPKI(t, func(path string) (int, string) {
		if path != "pki/revoke" {
			return 0, ""
		}
		v.mu.Lock()
		v.asked++
		refuse, during := v.refuse, v.during
		v.during = nil
		v.mu.Unlock()
		if during != nil {
			during()
		}
		if refuse {
			return http.StatusForbidden, "permission denied"
		}
		return 0, ""
	})
	return v
}

func (v *revokingVault) set(refuse bool, during func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.asked, v.refuse, v.during = 0, refuse, during
}

func (v *revokingVault) times() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.asked
}

func vaultIssuer(name, url string) string {
	return `{"name":"` + name + `","type":"vault_pki","config":{"address":"` + url + `","role":"web","auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"hush"}}`
}

// A version is revoked by the issuer that signed it, whatever the certificate has now.
func TestCompose_revokedByItsIssuer(t *testing.T) {
	before, after := newRevokingVault(t), newRevokingVault(t)
	f := &caApp{composed: newComposed(t, nil, nil)}
	f.admin = f.key(domain.DefaultTenant)
	first := f.post("/issuers", vaultIssuer("before", before.url))["id"].(string)
	second := f.post("/issuers", vaultIssuer("after", after.url))["id"].(string)
	path := "/certificates/" + f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+first+`"}`)["id"].(string)
	sign := func() string {
		return path + "/versions/" + f.do(f.admin, "POST", path+"/sign-csr", csrBody(t), http.StatusCreated)["id"].(string)
	}
	older, refused := sign(), sign()
	before.set(true, nil)
	const body = `{"reason":"superseded"}`
	f.do(f.admin, "POST", refused+"/revoke", body, http.StatusBadRequest)

	f.do(f.admin, "PATCH", path, `{"issuer_id":"`+second+`"}`, http.StatusOK)
	before.set(false, nil)
	f.do(f.admin, "POST", refused+"/revoke", body, http.StatusOK)
	newer := sign()
	f.do(f.admin, "DELETE", "/issuers/"+first, "", http.StatusConflict)
	f.do(f.admin, "POST", older+"/revoke", body, http.StatusOK)
	if before.times() != 2 || after.times() != 0 {
		t.Errorf("asked %d and %d times", before.times(), after.times())
	}
	f.do(f.admin, "DELETE", "/issuers/"+first, "", http.StatusNoContent) // nothing is left to revoke

	// Also after the certificate has left the internal CAs.
	f.do(f.admin, "PATCH", path, `{"provider_kind":"manual","issuer_id":null}`, http.StatusOK)
	if out := f.do(f.admin, "DELETE", "/issuers/"+second, "", http.StatusConflict); !strings.Contains(out["error"].(map[string]any)["message"].(string), "?force=true") {
		t.Errorf("%v", out)
	}
	f.do(f.admin, "POST", newer+"/revoke", body, http.StatusOK)
	if got := f.get(newer); after.times() != 1 || got["revoked_at"] == nil || got["issuer_id"] != second || got["provider_kind"] != "internal" {
		t.Errorf("asked %d times: %v", after.times(), got)
	}
}

// decided stores a version and that it is to be revoked, a while ago, as if the server had crashed before it told the CA.
func decided(t *testing.T, st port.TenantStore, cert, issuer uuid.UUID, ago, valid time.Duration) *domain.CertificateVersion {
	t.Helper()
	leaf, now := certtest.Server(t, nil, "v.test"), time.Now()
	v := &domain.CertificateVersion{CertificateID: cert, LeafPEM: leaf.PEM(), NotAfter: now.Add(valid), ProviderKind: domain.ProviderKindInternal, IssuerID: &issuer, Reopen: true}
	if err := st.InsertCertificateVersion(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartRevocation(t.Context(), port.RevocationRequest{
		CertificateID: cert, VersionID: &v.ID, Reason: domain.RevokedPrivilegeWithdrawn, At: now.Add(-ago), RequestedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	return v
}

// tried waits until the job of a pending revocation was tried.
func tried(t *testing.T, st port.TenantStore, v *domain.CertificateVersion) domain.Job {
	t.Helper()
	for range 400 {
		list, err := st.ListJobs(t.Context(), v.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("%d jobs, %v", len(list), err)
		}
		if j := list[0]; j.Attempts > 0 && j.State != domain.JobRunning {
			return j
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("nobody asked the CA again")
	return domain.Job{}
}

func TestCompose_revocationRetried(t *testing.T) {
	vault := newRevokingVault(t)
	f := &caApp{composed: newComposed(t, nil, nil)}
	f.admin = f.key(domain.DefaultTenant)
	issuer := f.post("/issuers", vaultIssuer("v", vault.url))["id"].(string)
	id := f.post("/certificates", `{"name":"v","domains":["v.test"],"issuer_id":"`+issuer+`"}`)["id"].(string)
	other := f.post("/certificates", `{"name":"wake","domains":["w.test"],"issuer_id":"`+f.post("/issuers", vaultIssuer("w", vault.url))["id"].(string)+`"}`)["id"].(string)
	st := f.st.Tenant(domain.DefaultTenant)
	// To wake the worker, something else is ordered.
	wake := func() { f.do(f.admin, "POST", "/certificates/"+other+"/issue", "", http.StatusAccepted) }
	path := func(v *domain.CertificateVersion) string { return "/certificates/" + id + "/versions/" + v.ID.String() }
	add := func(ago, valid time.Duration) *domain.CertificateVersion {
		return decided(t, st, uuid.MustParse(id), uuid.MustParse(issuer), ago, valid)
	}

	vault.set(true, nil)
	refused, expired := add(time.Hour, time.Hour), add(3*time.Hour, -time.Hour)
	wake()
	j := tried(t, st, refused)
	if wait := time.Until(j.RunAt); j.State != domain.JobQueued || wait < time.Minute || wait > 2*time.Minute || !strings.Contains(j.LastError, "policy") {
		t.Errorf("after a refusal: %+v", j)
	}
	if j := tried(t, st, expired); j.State != domain.JobSucceeded || vault.times() != 1 {
		t.Errorf("asked %d times, also about one that has expired: %+v", vault.times(), j)
	}
	if got := f.get(path(refused)); got["revocation_pending"] != true || got["revoked_at"] != nil {
		t.Errorf("%v", got)
	}

	// Somebody repeats it by hand just while it is retried.
	crashed := add(time.Hour, time.Hour)
	vault.set(false, func() { f.do(f.admin, "POST", path(crashed)+"/revoke", `{"reason":"superseded"}`, http.StatusOK) })
	wake()
	if j := tried(t, st, crashed); j.State != domain.JobSucceeded || vault.times() != 2 {
		t.Errorf("asked %d times: %+v", vault.times(), j)
	}
	alone := add(time.Hour, time.Hour)
	vault.set(false, nil)
	wake()
	if j := tried(t, st, alone); j.State != domain.JobSucceeded || vault.times() != 1 {
		t.Errorf("asked %d times: %+v", vault.times(), j)
	}
	if got := f.get(path(alone)); got["revoked_at"] == nil || got["revocation_pending"] != nil || got["revocation_reason"] != "privilege_withdrawn" {
		t.Errorf("%v", got)
	}
	events, err := f.st.ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(events, func(e domain.AuditEvent) bool {
		return e.Action == domain.AuditCertRevoke && e.Actor == "alice" && e.Details["version_id"] == alone.ID.String()
	}) {
		t.Error("the revocation is not in the audit log")
	}

	// Without its issuer nobody can be asked, now or later.
	lost := add(0, time.Hour)
	f.do(f.admin, "PATCH", "/certificates/"+id, `{"provider_kind":"manual","issuer_id":null}`, http.StatusOK)
	f.do(f.admin, "DELETE", "/issuers/"+issuer+"?force=true", "", http.StatusNoContent)
	f.do(f.admin, "POST", path(lost)+"/revoke", `{"reason":"superseded"}`, http.StatusBadRequest)
	if err := st.EnqueueJob(t.Context(), &domain.Job{Kind: domain.JobCertRevoke, SubjectID: lost.ID, MaxAttempts: 9, RunAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	wake()
	if j := tried(t, st, lost); j.State != domain.JobFailed || !strings.Contains(j.LastError, "was deleted here") {
		t.Errorf("%+v", j)
	}
}
