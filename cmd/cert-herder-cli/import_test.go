package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/cert-herder/cert-herder/internal/app"
	"github.com/cert-herder/cert-herder/internal/certtest"
	"github.com/cert-herder/cert-herder/internal/config"
	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
	"github.com/cert-herder/cert-herder/internal/pfxproc"
	"github.com/cert-herder/cert-herder/internal/port"
	sqlstore "github.com/cert-herder/cert-herder/internal/store/sql"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

// Both the client and the server in these tests start this program again to open PFX files.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == pfxproc.Command {
		pfxproc.Main()
	}
	if len(os.Args) > 1 && os.Args[1] == "import" { // the program itself, for tests with a terminal
		main()
	}
	os.Exit(m.Run())
}

const pfxPassword = "very-secret-password" // #nosec G101 -- pragma: allowlist secret

// logBuffer collects the log of the server, which runs in other goroutines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type service struct {
	*testing.T
	url, key string
	handler  http.Handler
	store    port.TenantStore
	system   *sqlstore.Store
	log      *logBuffer
}

// newService runs the composed server, with encryption, and an operator's API key.
func newService(t *testing.T) *service {
	t.Helper()
	s := &service{T: t, log: &logBuffer{}}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(s.log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	t.Setenv("CERT_HERDER_DEV_MODE", "true")
	t.Setenv("CERT_HERDER_AUTH_MODE", "disabled")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlstore.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sqltest.Migrate(t, db, sqlstore.Migrate)
	s.system = sqlstore.New(db, "sqlite")
	secret, err := keystore.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	master, err := keystore.ParseMasterKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.system.EnableEncryption(t.Context(), master); err != nil {
		t.Fatal(err)
	}
	s.store = s.system.Tenant(domain.DefaultTenant)
	s.key, err = s.store.CreateCredential(t.Context(), &domain.Credential{Name: "op", Role: domain.RoleOperator, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	h, start := app.Compose(cfg, s.system)
	ctx, cancel := context.WithCancel(context.Background())
	wait := start(ctx)
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.Close(); cancel(); wait() })
	s.url, s.handler = srv.URL, h
	return s
}

func (s *service) env() map[string]string {
	return map[string]string{"CERT_HERDER_URL": s.url, "CERT_HERDER_API_KEY": s.key}
}

func (s *service) certs() map[string]domain.Certificate {
	s.Helper()
	list, err := s.store.ListCertificates(s.Context())
	if err != nil {
		s.Fatal(err)
	}
	out := map[string]domain.Certificate{}
	for _, c := range list {
		out[c.Name] = c
	}
	return out
}

func (s *service) versions(c domain.Certificate) []domain.CertificateVersion {
	s.Helper()
	list, err := s.store.ListVersions(s.Context(), c.ID)
	if err != nil {
		s.Fatal(err)
	}
	return list
}

// cli runs the program.
func cli(t *testing.T, env map[string]string, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = run(t.Context(), environment{
		stdin: strings.NewReader(stdin), stdout: &out, stderr: &errs, getenv: func(k string) string { return env[k] },
		readPassword: func(context.Context) (string, error) { return "", errors.New("no terminal") },
	}, args)
	return code, out.String(), errs.String()
}

type repository struct {
	dir     string
	ca      *certtest.Cert
	secrets []string // that must never be printed or logged
}

func (r *repository) write(t *testing.T, name string, parts ...[]byte) {
	t.Helper()
	path := filepath.Join(r.dir, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, slices.Concat(parts...), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// legacyRepository resembles what people keep in Git.
func legacyRepository(t *testing.T) *repository {
	t.Helper()
	root := certtest.CA(t, nil, "Corp Root")
	r := &repository{dir: t.TempDir(), ca: certtest.CA(t, root, "Corp Issuing CA"), secrets: []string{pfxPassword}}
	key := func(c *certtest.Cert) []byte {
		text := c.KeyPEM(t)
		r.secrets = append(r.secrets, strings.Split(string(text), "\n")[1])
		return text
	}
	shop := certtest.Server(t, r.ca, "shop.test", certtest.Names("www.shop.test"))
	shopOld := certtest.Server(t, r.ca, "shop.test", certtest.Names("www.shop.test"), certtest.Valid(-400, -35))
	win := certtest.Server(t, r.ca, "win.test")
	pfx, err := pkcs12.LegacyDES.Encode(win.Key, win.Certificate, []*x509.Certificate{r.ca.Certificate}, pfxPassword)
	if err != nil {
		t.Fatal(err)
	}
	wild := certtest.Server(t, r.ca, "*.apps.test")
	partner := certtest.Server(t, r.ca, "partner.test")
	expired := certtest.Server(t, r.ca, "gone.test", certtest.Valid(-400, -5))

	r.write(t, "README.md", []byte("# Certificates\n"))
	r.write(t, ".git/config", shop.KeyPEM(t)) // not looked at
	r.write(t, "ca/chain.pem", r.ca.PEM(), root.PEM())
	r.write(t, "shop/2026/shop.crt", shop.PEM())
	r.write(t, "shop/2026/shop.key", key(shop))
	r.write(t, "shop/2025/shop.pem", shopOld.PEM(), key(shopOld))
	r.write(t, "backup/shop (copy).crt", shop.PEM())
	r.write(t, "windows/export.pfx", pfx)
	r.write(t, "apps/all.pem", key(wild), wild.PEM(), r.ca.PEM())
	r.write(t, "partner/cert.cer", partner.Raw)
	r.write(t, "gone/gone.pem", expired.PEM(), key(expired))
	r.write(t, "junk/broken.pem", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n"))
	r.write(t, "junk/old.p7b", pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: []byte{1}}))
	if runtime.GOOS != "windows" {
		r.write(t, "junk/\x1b[31mred.crt", []byte("nothing"))
		if err := os.Symlink("shop/2026/shop.crt", filepath.Join(r.dir, "current.crt")); err != nil {
			t.Fatal(err)
		}
	}
	r.write(t, "../passwords.txt", []byte("wrong\n"+pfxPassword+"\n"))
	return r
}

func (r *repository) checkSecrets(t *testing.T, where, text string) {
	t.Helper()
	for _, s := range r.secrets {
		if strings.Contains(text, s) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(s))) {
			t.Errorf("%s contains a secret", where)
		}
	}
	if strings.Contains(text, "\x1b") || strings.Contains(text, "PRIVATE KEY") {
		t.Errorf("%s contains a control character or key: %q", where, text)
	}
}

func contains(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in:\n%s", w, text)
		}
	}
}

func TestImport_wholePath(t *testing.T) {
	s := newService(t)
	r := legacyRepository(t)
	args := []string{"import", "--dir", r.dir, "--password-file", filepath.Join(r.dir, "../passwords.txt")}

	// Without a server, only the files are read.
	code, out, errs := cli(t, nil, "", append(args, "--dry-run")...)
	r.checkSecrets(t, "output", out+errs)
	contains(t, out, "4 can be imported, 2 skipped", "PKCS#7", `[31mred.crt`, "symbolic link", "Nothing was changed", "backup/shop (copy).crt and")
	if code != exitFailed { // because of the unreadable files in junk
		t.Errorf("exit code %d: %s", code, errs)
	}

	code, out, errs = cli(t, s.env(), "", append(args, "--dry-run")...)
	r.checkSecrets(t, "output", out+errs)
	contains(t, out, "4 to be created, 2 skipped", "wildcard.apps.test", "partner.test: no private key found")
	if code != exitFailed || len(s.certs()) != 0 {
		t.Fatalf("dry run: exit code %d, stored %v, %s", code, s.certs(), errs)
	}

	// Nothing happens without consent.
	if code, _, errs = cli(t, s.env(), "\n", args...); code != exitUsage || len(s.certs()) != 0 {
		t.Fatalf("refused: exit code %d, stored %v", code, s.certs())
	}
	contains(t, errs, "Import 4 certificate(s)", "marked as exposed")

	code, out, errs = cli(t, s.env(), "y\n", args...)
	r.checkSecrets(t, "output", out+errs)
	contains(t, out, "4 created, 2 skipped")
	certs := s.certs()
	if code != exitFailed || len(certs) != 4 {
		t.Fatalf("exit code %d, stored %v, %s", code, certs, errs)
	}
	for name, hasKey := range map[string]bool{"shop.test": true, "win.test": true, "wildcard.apps.test": true, "partner.test": false} {
		c := certs[name]
		v := s.versions(c)
		if c.Source != domain.SourceImported || c.KeyExposed != hasKey || len(v) != 1 || v[0].HasPrivateKey != hasKey || !bytes.Equal(v[0].ChainPEM, r.ca.PEM()) {
			t.Errorf("%s: %+v, versions %+v", name, c, v)
		}
	}

	// A second run changes nothing. Without the junk there is nothing to complain about.
	if err := os.RemoveAll(filepath.Join(r.dir, "junk")); err != nil {
		t.Fatal(err)
	}
	code, out, errs = cli(t, s.env(), "", append(args, "--yes", "--json")...)
	r.checkSecrets(t, "output", out+errs)
	var result struct {
		Certificates []struct{ Action, Name string }
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil || code != exitOK {
		t.Fatalf("exit code %d, %v: %s %s", code, err, out, errs)
	}
	present := 0
	for _, c := range result.Certificates {
		if c.Action == actionPresent {
			present++
		} else if c.Action != actionSkipped {
			t.Errorf("%+v", c)
		}
	}
	after := s.certs()
	for name, c := range certs {
		if after[name].Revision != c.Revision || !after[name].UpdatedAt.Equal(c.UpdatedAt) || len(s.versions(c)) != 1 {
			t.Errorf("%s was changed", name)
		}
	}
	if present != 4 || len(after) != 4 {
		t.Errorf("%d present, %d stored", present, len(after))
	}

	// Later the repository gets a new certificate, and one whose name is taken.
	next := certtest.Server(t, r.ca, "shop.test", certtest.Names("www.shop.test"), certtest.Valid(0, 90))
	r.write(t, "shop/2027/shop.pem", next.PEM(), next.KeyPEM(t))
	other := certtest.Server(t, r.ca, "win.test", certtest.Names("other.test"), certtest.Valid(0, 200)) // gets the name, being valid longest
	r.write(t, "win/other.pem", other.PEM(), other.KeyPEM(t))
	code, out, _ = cli(t, s.env(), "", append(args, "--yes", "--key-exposed=false")...)
	contains(t, out, "1 added as a new version", "name taken")
	if code != exitFailed {
		t.Errorf("exit code %d although one certificate was not imported", code)
	}
	if c := s.certs()["shop.test"]; len(s.versions(c)) != 2 || c.KeyExposed {
		t.Errorf("%+v", c)
	}

	r.checkSecrets(t, "the server's log", s.log.String())
	events, err := s.system.ListRecent(t.Context(), domain.DefaultTenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	r.checkSecrets(t, "the audit log", string(text))
	if n := strings.Count(string(text), string(domain.AuditCertImport)); n != 5 {
		t.Errorf("%d imports in the audit log", n)
	}
}

func TestImport_consumerAndDestination(t *testing.T) {
	s := newService(t)
	consumer := &domain.Consumer{Name: "team", NamePatterns: []string{"*.team.test"}}
	dest := &domain.Destination{Name: "vault", Type: domain.DestinationVaultKV, Config: []byte(`{"path_template":"certs/{consumer}/{name}"}`)}
	if err := errors.Join(s.store.CreateConsumer(t.Context(), consumer), s.store.CreateDestination(t.Context(), dest)); err != nil {
		t.Fatal(err)
	}
	r := &repository{dir: t.TempDir()}
	good, bad := certtest.Server(t, nil, "a.team.test"), certtest.Server(t, nil, "a.other.test")
	r.write(t, "a.pem", good.PEM(), good.KeyPEM(t))
	r.write(t, "b.pem", bad.PEM(), bad.KeyPEM(t))
	code, out, errs := cli(t, s.env(), "", "import", "--dir", r.dir, "--yes", "--consumer", "team", "--destination", dest.ID.String())
	contains(t, out, "not permitted", "1 created")
	c := s.certs()["a.team.test"]
	stored, err := s.store.GetCertificate(t.Context(), c.ID)
	if err != nil || stored == nil {
		t.Fatalf("%s %v", errs, err)
	}
	if code != exitFailed || len(s.certs()) != 1 || len(stored.Destinations) != 1 || stored.Destinations[0].Path != "certs/team/a.team.test" {
		t.Errorf("exit code %d, %+v", code, stored)
	}
	for _, args := range [][]string{{"--consumer", "nobody"}, {"--destination", "nowhere"}, {"--profile", "none"}} {
		code, _, errs := cli(t, s.env(), "", append([]string{"import", "--dir", r.dir, "--yes"}, args...)...)
		if code != exitUsage || !strings.Contains(errs, "has no") {
			t.Errorf("%v: %d %s", args, code, errs)
		}
	}
}

func TestImport_oneFailureDoesNotStopTheRest(t *testing.T) {
	s := newService(t)
	target := s.url
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"name":"a.test"`) && strings.Contains(string(body), `"dry_run":false`) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("{\"error\":{\"message\":\"\x1b[2Jbroken\"}}"))
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header = r.Header
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		defer func() { _ = res.Body.Close() }()
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	defer proxy.Close()
	r := &repository{dir: t.TempDir()}
	for _, name := range []string{"a.test", "b.test"} {
		c := certtest.Server(t, nil, name)
		r.write(t, name+".pem", c.PEM(), c.KeyPEM(t))
	}
	env := s.env()
	env["CERT_HERDER_URL"] = proxy.URL
	code, out, _ := cli(t, env, "", "import", "--dir", r.dir, "--yes")
	contains(t, out, "1 created, 1 failed")
	if code != exitFailed || len(s.certs()) != 1 {
		t.Errorf("exit code %d, stored %v", code, s.certs())
	}
	r.checkSecrets(t, "output", out)

	env["CERT_HERDER_API_KEY"] = "wrong"
	if code, _, errs := cli(t, env, "", "import", "--dir", r.dir, "--yes"); code != exitUsage || !strings.Contains(errs, "401") {
		t.Errorf("wrong key: %d %s", code, errs)
	}
}

func TestImport_exitCode(t *testing.T) {
	s := newService(t)
	bare, ca := certtest.Server(t, nil, "bare.test"), certtest.CA(t, nil, "CA")
	real, fake := certtest.Server(t, ca, "real.test"), certtest.Server(t, nil, "real.test")
	check := func(want int, text string, files map[string][]byte) {
		t.Helper()
		r := &repository{dir: t.TempDir()}
		for name, content := range files {
			r.write(t, name, content)
		}
		for _, mode := range []string{"--dry-run", "--yes"} {
			code, out, errs := cli(t, s.env(), "", "import", "--dir", r.dir, mode)
			contains(t, out, text)
			if code != want {
				t.Errorf("%s %s: exit code %d, want %d: %s", text, mode, code, want, errs)
			}
		}
	}
	check(exitOK, "bare.test", map[string][]byte{"a.pem": bare.PEM()})
	check(exitFailed, "key not stored", map[string][]byte{"a.pem": append(bare.PEM(), bare.KeyPEM(t)...)})
	check(exitFailed, "PKCS#7", map[string][]byte{"a.pem": bare.PEM(), "b.p7b": pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: []byte{1}})})
	check(exitFailed, "ambiguous", map[string][]byte{"a.pem": append(real.PEM(), real.KeyPEM(t)...), "b.pem": append(fake.PEM(), fake.KeyPEM(t)...)})
	if c := s.certs(); len(c) != 2 || !bytes.Equal(s.versions(c["real.test"])[0].LeafPEM, real.PEM()) {
		t.Errorf("stored %v", c)
	}
}

func TestImport_keysFollowConfirmation(t *testing.T) {
	s := newService(t)
	var sent logBuffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req importRequest
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		for _, f := range req.Files {
			_, _ = sent.Write(f.Content)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	env := s.env()
	env["CERT_HERDER_URL"] = srv.URL
	r := &repository{dir: t.TempDir()}
	c := certtest.Server(t, nil, "a.test")
	r.write(t, "a.pem", c.PEM(), c.KeyPEM(t))
	args := []string{"import", "--dir", r.dir}
	for _, tc := range []struct {
		stdin string
		more  []string
	}{{"", []string{"--dry-run"}}, {"n\n", nil}} {
		_, out, _ := cli(t, env, tc.stdin, append(args, tc.more...)...)
		contains(t, out, "to be created", "yes")
		if !strings.Contains(sent.String(), "CERTIFICATE") || strings.Contains(sent.String(), "PRIVATE KEY") {
			t.Fatalf("sent before confirmation: %s", sent.String())
		}
	}
	if code, _, errs := cli(t, env, "y\n", args...); code != exitOK || !strings.Contains(sent.String(), "PRIVATE KEY") {
		t.Errorf("exit code %d, %s", code, errs)
	}
	if c := s.certs()["a.test"]; !s.versions(c)[0].HasPrivateKey {
		t.Error("the key was not stored")
	}
}

func TestImport_refusesUnsafeServers(t *testing.T) {
	dir := t.TempDir()
	for url, ok := range map[string]bool{
		"http://certs.example.com": false, "http://127.0.0.1.example.com": false, "http://10.0.0.1": false, "ftp://localhost": false,
		"https://user:hunter2@certs.example.com": false, "certs.example.com": false,
		"https://certs.example.com": true, "http://localhost:8080": true, "http://127.0.0.1:1": true, "http://[::1]:1": true,
	} {
		code, _, errs := cli(t, map[string]string{"CERT_HERDER_URL": url, "CERT_HERDER_API_KEY": "k"}, "", "import", "--dir", dir, "--dry-run")
		if (code == exitOK) != ok || strings.Contains(errs, "hunter2") {
			t.Errorf("%s: %d %s", url, code, errs)
		}
	}

	// A redirect must not carry the keys elsewhere.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the redirect was followed") }))
	defer other.Close()
	redirect := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	c := certtest.Server(t, nil, "a.test")
	(&repository{dir: dir}).write(t, "a.pem", c.PEM(), c.KeyPEM(t))
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := cli(t, map[string]string{"CERT_HERDER_URL": redirect.URL, "CERT_HERDER_API_KEY_FILE": keyFile}, "", "import", "--dir", dir, "--dry-run")
	contains(t, out, "HTTP 307")
	if code != exitFailed {
		t.Errorf("exit code %d", code)
	}
}

func TestImport_usage(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{}, {"export"}, {"import"}, {"import", "--dir", dir}, {"import", "--dir", dir, "--json"}, {"import", "--dir", dir, "--dry-run", "extra"},
		{"import", "--dir", filepath.Join(dir, "missing"), "--dry-run"}, {"import", "--nonsense"},
		{"import", "--dir", dir, "--dry-run", "--password-file", filepath.Join(dir, "missing")}, {"import", "--dir", dir, "--dry-run", "--ask-password"},
	} {
		if code, _, errs := cli(t, nil, "", args...); code != exitUsage || errs == "" {
			t.Errorf("%v: exit code %d, %q", args, code, errs)
		}
	}
}

func (s *service) post(path, body string) (int, string) {
	s.Helper()
	req, err := http.NewRequestWithContext(s.Context(), http.MethodPost, s.url+"/api/v1"+path, strings.NewReader(body))
	if err != nil {
		s.Fatal(err)
	}
	req.Header.Set("X-API-Key", s.key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		s.Fatal(err)
	}
	return res.StatusCode, string(text)
}

// deadlineWriter records the read deadlines that a handler sets.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineWriter) SetReadDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

type lateBody struct{}

func (lateBody) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func TestServer_slowUploads(t *testing.T) {
	s := newService(t)
	cert := &domain.Certificate{Name: "m", ProviderKind: domain.ProviderKindManual, Domains: []string{"m.test"}, Status: domain.StatusDraft}
	if err := s.store.CreateCertificate(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"import", cert.ID.String() + "/versions"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/certificates/"+path, lateBody{})
		req.Header.Set("X-API-Key", s.key)
		w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		start := time.Now()
		s.handler.ServeHTTP(w, req)
		// The deadline must pass through everything that wraps the connection, and must not affect the next request.
		if len(w.deadlines) != 2 || w.deadlines[0].Before(start) || w.deadlines[0].After(start.Add(time.Minute)) || !w.deadlines[1].IsZero() {
			t.Errorf("%s: deadlines %v", path, w.deadlines)
		}
		if w.Code != http.StatusRequestTimeout {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestServer_uploads(t *testing.T) {
	s := newService(t)
	// A file made to occupy the decoder for hours is given up, and the next one is opened.
	hostile, err := os.ReadFile("../../internal/pfxproc/testdata/hidden-iterations.p12")
	if err != nil {
		t.Fatal(err)
	}
	good := certtest.Server(t, nil, "pfx.test")
	pfx, err := pkcs12.Modern2023.Encode(good.Key, good.Certificate, nil, pfxPassword)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	start := time.Now()
	code, body := s.post("/certificates/import", `{"files":[{"name":"evil.p12","content":"`+b64(hostile)+`"},{"name":"good.p12","content":"`+b64(pfx)+`"}],"passwords":["`+pfxPassword+`"]}`)
	contains(t, body, "too much time", `"action":"created"`)
	if code != http.StatusOK || time.Since(start) > 30*time.Second || strings.Contains(body, pfxPassword) {
		t.Errorf("%d after %s: %s", code, time.Since(start), body)
	}

	// The limit for imports is higher than for the rest of the API, but it exists.
	padding := func(n int) string { return b64(make([]byte, n)) }
	if code, body := s.post("/certificates/import", `{"files":[{"name":"a","content":"`+padding(1<<20)+`"},{"name":"b","content":"`+padding(1<<20)+`"}]}`); code != http.StatusOK {
		t.Errorf("two large files: %d %s", code, body)
	}
	if code, _ := s.post("/certificates/import", `{"files":[{"name":"a","content":"`+padding(7<<20)+`"}]}`); code != http.StatusRequestEntityTooLarge {
		t.Errorf("8 MiB: %d", code)
	}
	for body, want := range map[string]string{
		`{}`: "at least one", `{"files":[{"name":"","content":""}]}`: "name", `{"files":[{"name":"a","content":"%%"}]}`: "wrong type",
		`{"files":[{"name":"a","content":"` + padding(1<<20+1) + `"}]}`: "too large",
	} {
		if code, got := s.post("/certificates/import", body); code != http.StatusBadRequest || !strings.Contains(got, want) {
			t.Errorf("%d %s, want %q", code, got, want)
		}
	}

	// The CSR flow, from the CSR to the stored version.
	code, body = s.post("/certificates", `{"name":"csr","provider_kind":"manual","domains":["csr.test","10.0.0.1"]}`)
	var created struct{ ID string }
	if err := json.Unmarshal([]byte(body), &created); err != nil || code != http.StatusCreated {
		t.Fatalf("%d %s", code, body)
	}
	_, csrText := s.post("/certificates/"+created.ID+"/csr", "")
	block, _ := pem.Decode([]byte(csrText))
	if block == nil {
		t.Fatal(csrText)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || !slices.Equal(csr.DNSNames, []string{"csr.test"}) || len(csr.IPAddresses) != 1 {
		t.Fatalf("CSR %+v %v", csr, err)
	}
	ca := certtest.CA(t, nil, "CA")
	der, err := x509.CreateCertificate(nil, &x509.Certificate{
		SerialNumber: ca.SerialNumber, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
	}, ca.Certificate, csr.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	upload, err := json.Marshal(map[string]string{"certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "chain_pem": string(ca.PEM())})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{http.StatusCreated, http.StatusOK} { // the second time it is there already
		code, body = s.post("/certificates/"+created.ID+"/versions", string(upload))
		contains(t, body, `"has_private_key":true`, `"sequence":1`)
		if code != want {
			t.Errorf("upload: %d %s", code, body)
		}
	}
	if strings.Contains(s.log.String(), pfxPassword) {
		t.Error("the log contains a password")
	}
}
