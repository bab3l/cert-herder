package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"golang.org/x/crypto/bcrypt"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/audit"
	"github.com/cert-herder/cert-herder/internal/auth"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/renewal"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// TestMain lets the test binary be the child process that decodes PKCS#12 files.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == pfxproc.Command {
		pfxproc.Main()
		return
	}
	os.Exit(m.Run())
}

// observed is everything the service would export.
type observed struct {
	t       *testing.T
	spans   *tracetest.InMemoryExporter
	reader  *sdkmetric.ManualReader
	mu      sync.Mutex
	records []string
}

func observe(t *testing.T) *observed {
	o := &observed{t: t, spans: tracetest.NewInMemoryExporter(), reader: sdkmetric.NewManualReader()}
	tracer, propagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(o.spans)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	if err := telemetry.UseMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(o.reader))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		otel.SetTracerProvider(tracer)
		otel.SetTextMapPropagator(propagator)
		_ = telemetry.UseMeterProvider(metricnoop.NewMeterProvider())
	})
	return o
}

// logs also collects what the default logger gets from now on.
func (o *observed) logs() {
	telemetry.ExportLogs(otelslog.NewHandler("test", otelslog.WithLoggerProvider(sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(o))))))
}

// Export implements [sdklog.Exporter].
func (o *observed) Export(_ context.Context, records []sdklog.Record) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, r := range records {
		text := r.Body().String()
		r.WalkAttributes(func(kv attribute.KeyValue) bool { text += " " + string(kv.Key) + ":" + kv.Value.String(); return true })
		o.records = append(o.records, text)
	}
	return nil
}
func (*observed) Shutdown(context.Context) error   { return nil }
func (*observed) ForceFlush(context.Context) error { return nil }

func (o *observed) names() []string {
	var out []string
	for _, s := range o.spans.GetSpans() {
		out = append(out, s.Name)
	}
	return out
}

// text returns traces, metrics and logs in readable form.
func (o *observed) text() map[string]string {
	o.t.Helper()
	spans, err := json.Marshal(o.spans.GetSpans())
	if err != nil {
		o.t.Fatal(err)
	}
	var rm metricdata.ResourceMetrics
	if err := o.reader.Collect(o.t.Context(), &rm); err != nil {
		o.t.Fatal(err)
	}
	metrics, err := json.Marshal(rm)
	if err != nil {
		o.t.Fatal(err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return map[string]string{"traces": string(spans), "metrics": string(metrics), "logs": strings.Join(o.records, "\n")}
}

// lockedVault accepts only the login with this secret ID.
type lockedVault struct {
	vaultServer
	secretID, token string
}

func (v *lockedVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Traceparent") != "" {
		panic("sent our trace to Vault")
	}
	if r.URL.Path != "/v1/auth/approle/login" {
		if r.Header.Get("X-Vault-Token") != v.token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		v.vaultServer.ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(body), v.secretID) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":["invalid role or secret ID"]}`)
		return
	}
	_, _ = io.WriteString(w, `{"auth":{"client_token":"`+v.token+`","lease_duration":3600,"renewable":true}}`)
}

type fakeLDAP struct{ password string }

func (f fakeLDAP) DialURL(string) (auth.LDAPConnection, error) { return f, nil }
func (fakeLDAP) Close() error                                  { return nil }
func (f fakeLDAP) Bind(name, password string) error {
	if name == "uid=alice" && password != f.password {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials, io.EOF)
	}
	return nil
}
func (fakeLDAP) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "uid=alice"}}}, nil
}

// Everything that handles secrets runs, and none of them may be in what is exported.
func TestTelemetry_noSecrets(t *testing.T) {
	const (
		webPassword, ldapPassword, pfxPassword = "web-password-1", "ldap-password-1", "pfx-password-1"
		ldapBindPassword                       = "ldap-bind-password-1"
		wrongID                                = "wrong-secret-id-1"
		keyAuthorization                       = "challenge-token-1.thumbprint-1"
	)
	eabKey := []byte("eab-secret-eab-secret-eab-secret")
	eab := base64.RawURLEncoding.EncodeToString(eabKey)
	vault := &lockedVault{vaultServer: vaultServer{entries: map[string]string{}}, secretID: "vault-secret-id-1", token: "s.vault-token-1"}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte(webPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(users, []byte("alice:"+string(hash)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	o := observe(t)
	f := newComposed(t, map[string]string{"ZONE": "team.test"}, map[string]string{"CERT_HERDER_AUTH_MODE": "basic", "CERT_HERDER_BASIC_USERS_FILE": users})
	o.logs()
	f.ca.EAB = map[string][]byte{"team-account": eabKey}
	key := f.key(domain.DefaultTenant)
	secrets := map[string]string{
		"web password": webPassword, "LDAP password": ldapPassword, "LDAP bind password": ldapBindPassword, "PFX password": pfxPassword,
		"secret ID": vault.secretID, "refused secret ID": wrongID, "Vault token": vault.token, "EAB key": eab, "AWS secret": "aws-secret",
		"API key": key, "key authorization": keyAuthorization, "token of a challenge": "challenge-token-1", "password hash": string(hash),
	}
	id := func(m map[string]any) string { return m["id"].(string) }
	until := func(what string, ok func() bool) {
		t.Helper()
		for began := time.Now(); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Since(began) > 30*time.Second {
				t.Fatalf("%s: never\n%s", what, f.logs)
			}
		}
	}

	destination := func(name, secretID string) string {
		return id(f.do(key, "POST", "/destinations", `{"name":"`+name+`","type":"vault_kv","config":{"address":"`+srv.URL+`","mount":"kv","path_template":"{name}",`+
			`"auth":{"method":"approle","role_id":"r"}},"secrets":{"secret_id":"`+secretID+`"}}`, http.StatusCreated))
	}
	good, bad := destination("good", vault.secretID), destination("bad", wrongID)
	f.do(key, "POST", "/dns-zones", `{"provider":"route53","domain":"team.test","hosted_zone_id":"ZONE"}`, http.StatusCreated)
	issuer := id(f.do(key, "POST", "/issuers", `{"name":"ca","type":"acme","config":{"directory_url":"`+f.ca.URL+`/dir","eab_key_id":"team-account"},"secrets":{"eab_hmac":"`+eab+`"}}`, http.StatusCreated))
	issue := func(name, challenge string) string {
		cert := id(f.do(key, "POST", "/certificates", `{"name":"`+name+`","provider_kind":"acme","challenge_type":"`+challenge+`","domains":["`+name+`.team.test"],`+
			`"issuer_id":"`+issuer+`","destination_ids":["`+good+`"]}`, http.StatusCreated))
		f.do(key, "POST", "/certificates/"+cert+"/issue", "", http.StatusAccepted)
		until("deliver "+name, func() bool { return vault.has(name) })
		return cert
	}
	cert := issue("dns", "dns-01")
	f.ca.Kind = "http-01"
	issue("http", "http-01")

	// Key download.
	pemLines := func(what, text string) {
		n := 0
		for line := range strings.Lines(text) {
			if line = strings.TrimSpace(line); len(line) > 20 && !strings.HasPrefix(line, "-----") {
				n++
				secrets[what+" "+line[:8]] = line
			}
		}
		if n == 0 {
			t.Errorf("no %s in %q", what, text)
		}
	}
	secretLines := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "-----BEGIN") {
			t.Fatalf("%s: %d %s", what, w.Code, w.Body)
		}
		pemLines(what, strings.ReplaceAll(w.Body.String(), `\n`, "\n"))
	}
	get := func(method, path, body string, header http.Header) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header = header
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, req)
		return w
	}
	apiKey := http.Header{"X-Api-Key": {key}}
	version := latestVersion(t, f.st, domain.DefaultTenant, cert)
	w := get("GET", "/api/v1/certificates/"+cert+"/versions/"+version.ID.String()+"/private-key", "", apiKey)
	secretLines("private key", w)
	pfxURL := "/api/v1/certificates/" + cert + "/versions/current/pfx"
	secrets["download password"], secrets["short password"] = "download-password-1", "short-pw-1"
	if w := get("POST", pfxURL, `{"password":"download-password-1"}`, apiKey); w.Code != http.StatusOK {
		t.Fatalf("PFX: %d %s", w.Code, w.Body)
	}
	if w := get("POST", pfxURL, `{"password":"short-pw-1"}`, apiKey); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "short-pw-1") {
		t.Fatalf("short PFX password: %d %s", w.Code, w.Body)
	}

	// Upload, for a destination that refuses the login.
	manual := id(f.do(key, "POST", "/certificates", `{"name":"manual","provider_kind":"manual","domains":["manual.test"],"destination_ids":["`+bad+`"]}`, http.StatusCreated))
	upload := uploadBody(t, "manual.test")
	var parts struct {
		PrivateKeyPEM string `json:"private_key_pem"`
	}
	_ = json.Unmarshal([]byte(upload), &parts)
	pemLines("uploaded key", parts.PrivateKeyPEM)
	secretLines("CSR", get("POST", "/api/v1/certificates/"+manual+"/csr", `{}`, apiKey))
	f.do(key, "POST", "/certificates/"+manual+"/versions", upload, http.StatusCreated)
	until("refusal", func() bool { return strings.Contains(o.text()["metrics"], "login.refusals") })

	// Import of a PKCS#12 file.
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(5), DNSNames: []string{"pfx.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pfx, err := pkcs12.Modern2023.Encode(private, leaf, nil, pfxPassword)
	if err != nil {
		t.Fatal(err)
	}
	f.do(key, "POST", "/certificates/import", `{"files":[{"name":"a.pfx","content":"`+base64.StdEncoding.EncodeToString(pfx)+`"}],"passwords":["`+pfxPassword+`"]}`, http.StatusOK)

	// HTTP-01, and logins.
	if err := f.st.Tenant(domain.DefaultTenant).HTTP01Tokens().Put(t.Context(), "challenge-token-1", keyAuthorization); err != nil {
		t.Fatal(err)
	}
	if w := get("GET", "/.well-known/acme-challenge/challenge-token-1", "", http.Header{}); w.Body.String() != keyAuthorization {
		t.Errorf("challenge: %s", w.Body)
	}
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	w = get("POST", "/web/login?next=/%3Ftoken=in-the-query-1", url.Values{"username": {"alice"}, "password": {webPassword}}.Encode(), form)
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) == 0 {
		t.Fatalf("login: %d", w.Code)
	}
	secrets["session"], secrets["query"] = w.Result().Cookies()[0].Value, "in-the-query-1"
	get("POST", "/web/login", url.Values{"username": {"alice"}, "password": {ldapPassword}}.Encode(), form) // refused

	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	cfg.Auth.Mode, cfg.Auth.LDAPBindDN, cfg.Auth.LDAPBindPassword, cfg.Auth.LDAPUserFilter = "ldap", "cn=service", ldapBindPassword, "(uid=%s)"
	h := NewHandler(cfg, st, &audit.Logger{Repo: st}, nil, nil, renewal.NewPolicy(cfg.ACME), auth.WithLDAPDialer(fakeLDAP{ldapPassword}))
	for password, status := range map[string]int{ldapPassword: http.StatusSeeOther, webPassword: http.StatusUnauthorized} {
		req := httptest.NewRequest("POST", "/web/login", strings.NewReader(url.Values{"username": {"alice"}, "password": {password}}.Encode()))
		req.Header = form
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, req); w.Code != status {
			t.Errorf("LDAP login: %d, want %d", w.Code, status)
		}
	}

	// All of it was recorded.
	want := []string{
		"POST /api/v1/certificates/{id}/issue", "GET /.well-known/acme-challenge/{token}", "POST /web/login",
		"acme.issue", "acme.account", "acme.order", "acme.challenge", "acme.finalize", "acme POST",
		"dns.present", "dns.wait_in_sync", "dns.clean_up", "route53 ChangeResourceRecordSets",
		"delivery.deliver", "vault login", "vault write", "pfx.decode", "ldap bind", "db InsertCertificateVersion",
	}
	until("every span", func() bool {
		names := o.names()
		return !slices.ContainsFunc(want, func(n string) bool { return !slices.Contains(names, n) })
	})
	text := o.text()
	for _, name := range []string{"cert_herder.job.duration", "cert_herder.issuance.duration", "cert_herder.delivery.duration", "cert_herder.outgoing.request.duration",
		"http.server.request.duration", "cert_herder.destination.login.refusals", "cert_herder.imports", "cert_herder.certificates_by_expiry"} {
		if !strings.Contains(text["metrics"], name) {
			t.Errorf("no metric %s", name)
		}
	}
	for _, line := range []string{"request method:POST route:/api/v1/certificates/{id}/issue status:202", "logger:lego", "job done", "kind:cert.issue"} {
		if !strings.Contains(text["logs"], line) {
			t.Errorf("no log of %q in %s", line, text["logs"])
		}
	}
	encoded := regexp.MustCompile(`[A-Za-z0-9+/_=-]{80,}`)
	for kind, all := range text {
		for name, secret := range secrets {
			if strings.Contains(all, secret) {
				t.Errorf("the %s contain the %s", kind, name)
			}
		}
		if s := encoded.FindString(all); s != "" || strings.Contains(all, "PRIVATE KEY") || strings.Contains(all, "CERTIFICATE REQUEST") {
			t.Errorf("the %s contain something like a key: %s", kind, s)
		}
	}
}

func TestRecord_aborted(t *testing.T) {
	o := observe(t)
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	o.logs()
	r := chi.NewRouter()
	r.Use(record)
	r.Get("/x/{id}", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x/1", nil))
	}()
	if n := o.names(); len(n) != 1 || n[0] != "GET /x/{id}" {
		t.Errorf("spans %q", n)
	}
	if len(o.records) != 1 || !strings.Contains(o.records[0], "aborted:true") || !strings.Contains(o.text()["metrics"], "http.server.request.duration") {
		t.Errorf("log %q", o.records)
	}
}

func TestRecord(t *testing.T) {
	cfg, st, cleanup := testAppDeps(t)
	defer cleanup()
	o := observe(t)
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	o.logs()
	h := NewHandler(cfg, st, &audit.Logger{Repo: st}, nil, nil, renewal.NewPolicy(cfg.ACME))
	const caller = "0af7651916cd43dd8448eb211c80319c"
	for _, r := range [][2]string{{"GET", "/health"}, {"GET", "/metrics"}, {"GET", "/api/v1/certificates/private-path"}, {"BREW", "/pot"}} {
		req := httptest.NewRequest(r[0], r[1], nil)
		req.Header.Set("Traceparent", "00-"+caller+"-b7ad6b7169203331-01")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	names := o.names()
	names = slices.DeleteFunc(names, func(n string) bool { return strings.HasPrefix(n, "db ") })
	if len(names) != 2 || !strings.HasPrefix(names[0], "GET /api/v1/") || !strings.HasPrefix(names[1], "_OTHER ") {
		t.Errorf("spans %q", names)
	}
	if got := o.spans.GetSpans()[0].SpanContext.TraceID().String(); got != caller {
		t.Errorf("not in the caller's trace: %s", got)
	}
	for kind, s := range o.text() {
		if strings.Contains(s, "private-path") || strings.Contains(s, "/pot") || strings.Contains(s, "BREW") {
			t.Errorf("the %s contain what the caller chose: %s", kind, s)
		}
	}
	if len(o.records) != 2 || !strings.Contains(o.records[0], "status:401") {
		t.Errorf("log %q", o.records)
	}

	cfg.MetricsListenAddr = "127.0.0.1:0"
	w := httptest.NewRecorder()
	NewHandler(cfg, st, &audit.Logger{Repo: st}, nil, nil, renewal.NewPolicy(cfg.ACME)).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "cert_herder") || w.Code == http.StatusOK && !strings.Contains(w.Body.String(), "<html") {
		t.Errorf("/metrics is still served: %d %s", w.Code, w.Body)
	}
}
