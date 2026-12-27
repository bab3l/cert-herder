package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/dns/route53test"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/provider/acme/acmetest"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
)

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The whole service, configured only through its API, issues for a tenant by dns-01 and then renews.
func TestCompose_issuesByDNS01(t *testing.T) {
	ca := acmetest.New(t)
	hmacKey := bytes.Repeat([]byte("hmac"), 8)
	secret := base64.RawURLEncoding.EncodeToString(hmacKey)
	ca.EAB = map[string][]byte{"team-account": hmacKey}
	ca.RenewalInfo = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]time.Time{
			"start": time.Now().Add(40 * time.Minute), "end": time.Now().Add(41 * time.Minute),
		}})
	}
	r53 := route53test.New(t, map[string]string{"ZTEAM": "team.test"})
	none := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL": r53.URL, "AWS_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "BASE", "AWS_SECRET_ACCESS_KEY": "aws-secret",
		"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_PROFILE": "", "AWS_SESSION_TOKEN": "",
		"CERT_HERDER_DEV_MODE": "true", "CERT_HERDER_AUTH_MODE": "disabled",
	} {
		t.Setenv(k, v)
	}
	logs := &lockedBuffer{}
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlstore.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := sqlstore.Migrate(t.Context(), db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	st := sqlstore.New(db, "sqlite")
	h, start := Compose(cfg, st)
	ctx, cancel := context.WithCancel(t.Context())
	wait := start(ctx)
	defer func() { cancel(); wait() }()

	key := func(tenant domain.TenantID) string {
		k, err := st.Tenant(tenant).CreateCredential(t.Context(), &domain.Credential{Name: "k", Role: domain.RoleAdmin, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	var seen strings.Builder
	do := func(key, method, path, body string, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		seen.WriteString(w.Body.String())
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	// run queues a job and returns it when it has ended.
	run := func(key, path string) map[string]any {
		t.Helper()
		j := do(key, "POST", path, "", http.StatusAccepted)
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			j = do(key, "GET", "/jobs/"+j["id"].(string), "", http.StatusOK)
			if s := j["state"]; s != string(domain.JobQueued) && s != string(domain.JobRunning) {
				return j
			}
			if j["state"] == string(domain.JobQueued) && j["last_error"] != nil {
				return j // waiting to try again
			}
		}
		t.Fatalf("the job did not end: %v", j)
		return nil
	}

	admin := key(domain.DefaultTenant)
	team := &domain.Tenant{Name: "team"}
	if err := st.CreateTenant(t.Context(), team); err != nil {
		t.Fatal(err)
	}
	own := key(team.ID)
	issuer := do(own, "POST", "/issuers", `{"name":"ca","type":"acme","config":{"directory_url":"`+ca.URL+`/dir","contact_email":"ops@team.test","eab_key_id":"team-account"},`+
		`"secrets":{"eab_hmac":"`+secret+`"}}`, http.StatusCreated)["id"].(string)
	profile := do(own, "POST", "/profiles", `{"name":"web","usage":"server","key_type":"ec384","reuse_key":true,"name_patterns":["**"]}`, http.StatusCreated)["id"].(string)
	cert := "/certificates/" + do(own, "POST", "/certificates", `{"name":"web","provider_kind":"acme","challenge_type":"dns-01","domains":["team.test","*.team.test"],`+
		`"issuer_id":"`+issuer+`","profile_id":"`+profile+`"}`, http.StatusCreated)["id"].(string)

	if j := run(own, cert+"/issue"); !strings.Contains(fmt.Sprint(j["last_error"]), "needs a DNS zone") {
		t.Errorf("without a zone: %v", j)
	}
	do(admin, "POST", "/tenants/"+string(team.ID)+"/dns-zones", `{"provider":"route53","domain":"team.test","hosted_zone_id":"ZTEAM"}`, http.StatusCreated)
	// The failed job of the first certificate waits before it tries again, so use another one.
	cert = "/certificates/" + do(own, "POST", "/certificates", `{"name":"web2","provider_kind":"acme","challenge_type":"dns-01","domains":["team.test","*.team.test"],`+
		`"issuer_id":"`+issuer+`","profile_id":"`+profile+`"}`, http.StatusCreated)["id"].(string)

	var keys []*ecdsa.PublicKey
	for _, action := range []string{"/issue", "/renew"} {
		if j := run(own, cert+action); j["state"] != string(domain.JobSucceeded) {
			t.Fatalf("%s: %v\n%s", action, j, logs)
		}
		leaf := latestLeaf(t, st, team.ID, strings.TrimPrefix(cert, "/certificates/"))
		if !slices.Equal(leaf.DNSNames, []string{"team.test", "*.team.test"}) {
			t.Errorf("%s: names %v", action, leaf.DNSNames)
		}
		keys = append(keys, leaf.PublicKey.(*ecdsa.PublicKey))
	}
	if keys[0].Curve.Params().BitSize != 384 || !keys[0].Equal(keys[1]) {
		t.Error("the profile's key type or reuse_key was not followed")
	}
	if left := r53.All(); len(left) != 0 {
		t.Errorf("TXT records left: %v", left)
	}
	if !slices.Contains(r53.Calls(), "ChangeResourceRecordSets") {
		t.Error("no TXT record was ever written")
	}

	// The CA's advice arrives on its own.
	latest := func() *domain.CertificateVersion {
		return latestVersion(t, st, team.ID, strings.TrimPrefix(cert, "/certificates/"))
	}
	for deadline := time.Now().Add(10 * time.Second); latest().RenewAfter == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no renewal advice was stored\n%s", logs)
		}
	}
	if in := time.Until(*latest().RenewAfter); in < 38*time.Minute || in > 41*time.Minute {
		t.Errorf("renews in %s", in)
	}

	events, err := st.ListRecent(t.Context(), team.ID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	trail, _ := json.Marshal(events)
	for name, text := range map[string]string{"responses": seen.String(), "log": logs.String(), "audit log": string(trail)} {
		for _, hidden := range []string{secret, "aws-secret", "PRIVATE KEY"} {
			if strings.Contains(text, hidden) {
				t.Errorf("%s contain %q", name, hidden)
			}
		}
	}
}

func latestVersion(t *testing.T, st *sqlstore.Store, tenant domain.TenantID, cert string) *domain.CertificateVersion {
	t.Helper()
	list, err := st.Tenant(tenant).ListCertificates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.ID.String() == cert {
			v, err := st.Tenant(tenant).GetLatestVersion(t.Context(), c.ID)
			if err != nil || v == nil {
				t.Fatalf("latest version: %v %v", v, err)
			}
			return v
		}
	}
	t.Fatal("no such certificate")
	return nil
}

func latestLeaf(t *testing.T, st *sqlstore.Store, tenant domain.TenantID, cert string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(latestVersion(t, st, tenant, cert).LeafPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
