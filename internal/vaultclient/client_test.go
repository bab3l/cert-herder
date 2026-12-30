package vaultclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
)

const testSecretID = "the-secret-id"

// fakeVault implements the token endpoints and one readable path, secret/ok. Anything else is
// denied by policy.
type fakeVault struct {
	mu        sync.Mutex
	valid     map[string]bool
	logins    int
	renewals  int
	ttl       int
	renewTTL  int  // ttl granted by a renewal
	explicit  bool // name the invalid token in errors, as newer Vault versions do
	noLookup  bool // the policy denies lookup-self
	noMounts  bool // a proxy denies sys/internal/ui/mounts
	loginFail func(w http.ResponseWriter) bool
	renewFail func(w http.ResponseWriter) bool
}

func vaultError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := func(token string, ttl int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
			"client_token": token, "lease_duration": ttl, "renewable": true,
		}})
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == "auth/approle/login" {
		f.logins++
		if f.loginFail != nil && f.loginFail(w) {
			return
		}
		token := fmt.Sprintf("token-%d", f.logins)
		f.valid[token] = true
		auth(token, f.ttl)
		return
	}
	token := r.Header.Get("X-Vault-Token")
	if !f.valid[token] {
		if f.explicit {
			vaultError(w, 403, "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n")
		} else {
			vaultError(w, 403, "permission denied")
		}
		return
	}
	switch {
	case path == "auth/token/renew-self":
		f.renewals++
		if f.renewFail != nil && f.renewFail(w) {
			return
		}
		auth(token, f.renewTTL)
	case path == "auth/token/lookup-self" && !f.noLookup:
		_, _ = fmt.Fprintf(w, `{"data":{"ttl":%d,"renewable":true}}`, f.ttl)
	case path == "sys/internal/ui/mounts" && !f.noMounts:
		_, _ = io.WriteString(w, `{"data":{"auth":{},"secret":{}}}`)
	case path == "secret/ok":
		_, _ = io.WriteString(w, `{"data":{"value":"v"}}`)
	default:
		vaultError(w, 403, "1 error occurred:\n\t* permission denied\n\n")
	}
}

func (f *fakeVault) revokeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.valid)
}

func (f *fakeVault) counts() (logins, renewals int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, f.renewals
}

// clock is a settable time source.
type clock struct{ offset atomic.Int64 }

func (c *clock) now() time.Time          { return time.Unix(1_800_000_000+c.offset.Load(), 0) }
func (c *clock) advance(d time.Duration) { c.offset.Add(int64(d / time.Second)) }

func newFake(t *testing.T) (*fakeVault, *Client, *clock) {
	t.Helper()
	f := &fakeVault{valid: map[string]bool{}, ttl: 3600, renewTTL: 3600}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, AppRole: &AppRole{RoleID: "the-role-id", SecretID: testSecretID}})
	clk := &clock{}
	c.now = clk.now
	return f, c, clk
}

func mustNew(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func get(c *Client, path string) error {
	return c.Do(context.Background(), http.MethodGet, path, nil, nil)
}

func wantOK(t *testing.T, c *Client) {
	t.Helper()
	var out struct{ Value string }
	if err := c.Do(context.Background(), http.MethodGet, "secret/ok", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Value != "v" {
		t.Fatalf("value %q", out.Value)
	}
}

func wantCounts(t *testing.T, f *fakeVault, logins, renewals int) {
	t.Helper()
	l, r := f.counts()
	if l != logins || r != renewals {
		t.Fatalf("logins %d, renewals %d; want %d, %d", l, r, logins, renewals)
	}
}

func TestNew_Validation(t *testing.T) {
	role := &AppRole{RoleID: "r", SecretID: testSecretID}
	for name, cfg := range map[string]Config{
		"no address":         {Token: "t"},
		"plain http":         {Address: "http://vault:8200", Token: "t"},
		"other scheme":       {Address: "ftp://vault", Token: "t", AllowHTTP: true},
		"no scheme":          {Address: "vault:8200", Token: "t"},
		"credentials in URL": {Address: "https://u:hunter2@vault", Token: "t"},
		"bad URL":            {Address: "https://u:hunter2@va ult", Token: "t"},
		"no login":           {Address: "https://vault"},
		"two logins":         {Address: "https://vault", Token: "t", AppRole: role},
		"no secret ID":       {Address: "https://vault", AppRole: &AppRole{RoleID: "r"}},
		"mount traversal":    {Address: "https://vault", AppRole: &AppRole{Mount: "a/../b", RoleID: "r", SecretID: "s"}},
		"bad CA":             {Address: "https://vault", Token: "t", CACertPEM: []byte("nonsense")},
	} {
		_, err := New(cfg)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), testSecretID) {
			t.Errorf("%s: secret in error: %v", name, err)
		}
	}
}

func TestConcurrentCallersShareOneLogin(t *testing.T) {
	f, c, _ := newFake(t)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := get(c, "secret/ok"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	wantCounts(t, f, 1, 0)

	f.revokeAll()
	for range 50 {
		wg.Go(func() {
			if err := get(c, "secret/ok"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	wantCounts(t, f, 2, 0)
}

func TestCancelledCallerDoesNotFailOthers(t *testing.T) {
	f, c, _ := newFake(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.loginFail = func(http.ResponseWriter) bool { close(entered); <-release; return false }

	ctx, cancel := context.WithCancel(context.Background())
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- c.Do(ctx, http.MethodGet, "secret/ok", nil, nil) }()
	<-entered
	go func() { second <- get(c, "secret/ok") }()
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller got %v", err)
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	wantCounts(t, f, 1, 0)
}

func TestRenewsThenReplacesToken(t *testing.T) {
	f, c, clk := newFake(t)
	wantOK(t, c)
	clk.advance(29 * time.Minute)
	wantOK(t, c)
	wantCounts(t, f, 1, 0)
	clk.advance(2 * time.Minute)
	wantOK(t, c)
	wantOK(t, c)
	wantCounts(t, f, 1, 1)

	// Close to the maximum TTL a renewal grants only what is left.
	f.renewTTL = 600
	clk.advance(31 * time.Minute)
	wantOK(t, c)
	wantCounts(t, f, 2, 2)

	// Unused for longer than its lifetime: no pointless renewal.
	clk.advance(2 * time.Hour)
	wantOK(t, c)
	wantCounts(t, f, 3, 2)
}

func TestRenewalRefused_LogsIn(t *testing.T) {
	f, c, clk := newFake(t)
	f.renewFail = func(w http.ResponseWriter) bool { vaultError(w, 403, "permission denied"); return true }
	wantOK(t, c)
	clk.advance(31 * time.Minute)
	wantOK(t, c)
	wantCounts(t, f, 2, 1)
}

func TestRenewalUnavailable_KeepsValidToken(t *testing.T) {
	f, c, clk := newFake(t)
	down := func(w http.ResponseWriter) bool { vaultError(w, 500, "internal error"); return true }
	f.renewFail, f.loginFail = down, nil
	wantOK(t, c)
	clk.advance(31 * time.Minute)
	wantOK(t, c)
	wantOK(t, c)
	wantCounts(t, f, 1, 1) // tried once, and not again on every call
	clk.advance(16 * time.Minute)
	wantOK(t, c)
	wantCounts(t, f, 1, 2)
}

func TestRevokedToken(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		t.Run(fmt.Sprintf("explicit=%v", explicit), func(t *testing.T) {
			f, c, _ := newFake(t)
			f.explicit = explicit
			wantOK(t, c)
			for i := range 3 { // however often it happens
				f.revokeAll()
				wantOK(t, c)
				wantCounts(t, f, 2+i, 0)
			}
		})
	}
}

func TestDeniedByPolicy_NoLoginStorm(t *testing.T) {
	for _, noMounts := range []bool{false, true} {
		t.Run(fmt.Sprintf("noMounts=%v", noMounts), func(t *testing.T) {
			f, c, clk := newFake(t)
			f.noLookup, f.noMounts = true, noMounts
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					if err := get(c, "secret/other"); !errors.Is(err, port.ErrRejected) {
						t.Errorf("got %v, want rejected", err)
					}
				})
			}
			wg.Wait()
			if !noMounts {
				wantCounts(t, f, 1, 0)
				return
			}
			// Here a denial looks the same as a revoked token, so one login per minute is allowed.
			wantCounts(t, f, 2, 0)
			clk.advance(2 * time.Minute)
			f.revokeAll()
			wantOK(t, c)
			wantCounts(t, f, 3, 0)
		})
	}
}

func TestFailedLogin_PausesThenRecovers(t *testing.T) {
	for _, tc := range []struct {
		status  int
		refused bool
		pause   time.Duration
	}{{400, true, loginPauseRefused}, {403, true, loginPauseRefused}, {503, false, loginPauseOther}} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			f, c, clk := newFake(t)
			fail := func(w http.ResponseWriter) bool { vaultError(w, tc.status, "no"); return true }
			f.loginFail = fail
			burst := func() {
				t.Helper()
				var wg sync.WaitGroup
				for range 30 {
					wg.Go(func() {
						err := get(c, "secret/ok")
						if err == nil || errors.Is(err, port.ErrRejected) || errors.Is(err, ErrLogin) != tc.refused {
							t.Errorf("got %v", err)
						}
					})
				}
				wg.Wait()
			}
			burst()
			burst()
			wantCounts(t, f, 1, 0)
			clk.advance(tc.pause - time.Second)
			burst()
			wantCounts(t, f, 1, 0)
			clk.advance(time.Second)
			burst()
			wantCounts(t, f, 2, 0)

			// The cause is repaired. A new client works at once, the old one after its pause.
			f.loginFail = nil
			fresh := mustNew(t, Config{Address: c.base.String(), AllowHTTP: true, AppRole: c.appRole})
			wantOK(t, fresh)
			wantCounts(t, f, 3, 0)
			clk.advance(tc.pause)
			wantOK(t, c)
			wantCounts(t, f, 4, 0)

			// A later failure starts a new pause.
			f.loginFail = fail
			f.revokeAll()
			burst()
			wantCounts(t, f, 5, 0)
		})
	}
}

func TestStaticToken(t *testing.T) {
	f, roleClient, clk := newFake(t)
	f.valid["fixed"] = true
	c := mustNew(t, Config{Address: roleClient.base.String(), AllowHTTP: true, Token: " fixed\n"})
	c.now = clk.now
	wantOK(t, c)
	clk.advance(31 * time.Minute)
	wantOK(t, c)
	wantCounts(t, f, 0, 1)
	if err := get(c, "secret/other"); !errors.Is(err, port.ErrRejected) || errors.Is(err, ErrLogin) {
		t.Fatalf("denied by policy: got %v", err)
	}
	f.noLookup = true
	restricted := mustNew(t, Config{Address: roleClient.base.String(), AllowHTTP: true, Token: "fixed"})
	if err := get(restricted, "secret/other"); !errors.Is(err, port.ErrRejected) || errors.Is(err, ErrLogin) {
		t.Fatalf("denied by policy, without lookup-self: got %v", err)
	}
	f.revokeAll()
	err := get(c, "secret/ok")
	if !errors.Is(err, ErrLogin) || errors.Is(err, port.ErrRejected) || strings.Contains(err.Error(), "fixed") {
		t.Fatalf("got %v", err)
	}
	wantCounts(t, f, 0, 1)
}

func TestErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		status   int
		msg      string
		rejected bool
	}{
		{400, "invalid request", true},
		{400, "Upgrading from non-versioned to versioned data. This backend will be unavailable for a brief period and will resume service shortly.", false},
		{403, "permission denied", true},
		{404, "no handler for route", true},
		{412, "required index state not present", false},
		{429, "request path: rate limit quota exceeded", false},
		{500, "internal error", false},
		{503, "Vault is sealed", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { vaultError(w, tc.status, tc.msg) }))
		role := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, AppRole: &AppRole{RoleID: "r", SecretID: testSecretID}})
		token := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"})
		err := get(role, "secret/ok")
		if err == nil || errors.Is(err, port.ErrRejected) || errors.Is(err, ErrLogin) != tc.rejected {
			t.Errorf("login, %d %s: got %v, want login error=%v", tc.status, tc.msg, err, tc.rejected)
		}
		var ve *Error
		if errors.Is(err, ErrLogin) && errors.As(err, &ve) {
			t.Errorf("login, %d: the status looks like an answer about the path", tc.status)
		}
		err = get(token, "secret/ok")
		if tc.status == 403 { // this server denies everything, so it is the token
			if !errors.Is(err, ErrLogin) || errors.Is(err, port.ErrRejected) {
				t.Errorf("invalid token: got %v", err)
			}
		} else if err == nil || errors.Is(err, port.ErrRejected) != tc.rejected || errors.Is(err, ErrLogin) {
			t.Errorf("%d %s: got %v, want rejected=%v", tc.status, tc.msg, err, tc.rejected)
		}
		srv.Close()
		if err := get(token, "secret/ok"); err == nil || errors.Is(err, port.ErrRejected) {
			t.Errorf("connection refused: got %v, want a retryable error", err)
		}
	}
}

func TestTLSIsVerified(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer srv.Close()
	srv.Config.ErrorLog = nil
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := get(mustNew(t, Config{Address: srv.URL, Token: "t0ken", CACertPEM: ca}), "x"); err != nil {
		t.Fatalf("right CA: %v", err)
	}
	err := get(mustNew(t, Config{Address: srv.URL, Token: "t0ken"}), "x")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unknown CA: got %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	err := get(mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"}), "x")
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("got %v", err)
	}
	if leaked.Load() {
		t.Fatal("the request was sent to another host")
	}
}

func TestEnvironmentIsIgnored(t *testing.T) {
	for k, v := range map[string]string{
		"VAULT_ADDR": "https://wrong.invalid", "VAULT_TOKEN": "env-token", "VAULT_NAMESPACE": "env-ns",
		"VAULT_CACERT": "/does/not/exist", "VAULT_SKIP_VERIFY": "true",
	} {
		t.Setenv(k, v)
	}
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { header = r.Header.Clone() }))
	defer srv.Close()
	if err := get(mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"}), "x"); err != nil {
		t.Fatal(err)
	}
	if header.Get("X-Vault-Token") != "t0ken" || header.Get("X-Vault-Namespace") != "" {
		t.Fatalf("headers %v", header)
	}
	if err := get(mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken", Namespace: "team/a/"}), "x"); err != nil {
		t.Fatal(err)
	}
	if got := header.Get("X-Vault-Namespace"); got != "team/a" {
		t.Fatalf("namespace %q", got)
	}
}

func TestErrorsContainNoSecrets(t *testing.T) {
	// A server or proxy that repeats what it was sent, as an error and as a malformed success.
	for _, status := range []int{400, 200} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(status)
			if status == 200 {
				_, _ = fmt.Fprintf(w, "%s %s", r.Header.Get("X-Vault-Token"), body)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{r.Header.Get("X-Vault-Token"), string(body)}})
		}))
		role := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, AppRole: &AppRole{RoleID: "the-role-id", SecretID: testSecretID}})
		token := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"})
		body := map[string]string{"key": "-----BEGIN PRIVATE " + "KEY-----\nMATERIAL"}
		for _, c := range []*Client{role, token} {
			err := c.Do(context.Background(), http.MethodPost, "x", body, nil)
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, secret := range []string{testSecretID, "the-role-id", "t0ken", "MATERIAL"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("status %d: %q in error %v", status, secret, err)
				}
			}
		}
		srv.Close()
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	c := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Do(ctx, http.MethodGet, "x", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if c.http.Timeout != requestTimeout {
		t.Fatal("requests have no time limit")
	}
	c = mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"})
	c.http.Timeout = 20 * time.Millisecond
	if err := get(c, "x"); err == nil || errors.Is(err, port.ErrRejected) {
		t.Fatalf("got %v, want a retryable error", err)
	}
}

func TestPathsAreCheckedAndEscaped(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RequestURI }))
	defer srv.Close()
	c := mustNew(t, Config{Address: srv.URL + "/prefix/", AllowHTTP: true, Token: "t0ken"})
	for _, p := range []string{"", "/a", "a/", "a//b", "a/../b", "a/./b", ".."} {
		if err := get(c, p); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
	if err := get(c, "a/b?c#d%2e"); err != nil {
		t.Fatal(err)
	}
	if got != "/prefix/v1/a/b%3Fc%23d%252e" {
		t.Fatalf("request URI %q", got)
	}
}

// The secret ID is replaced or expires while the token still works.
func TestLoginRefused_KeepsValidToken(t *testing.T) {
	f, c, clk := newFake(t)
	f.renewFail = func(w http.ResponseWriter) bool { vaultError(w, 403, "permission denied"); return true }
	wantOK(t, c)
	f.loginFail = func(w http.ResponseWriter) bool { vaultError(w, 400, "invalid secret id"); return true }
	var at []int // minutes of the refusals
	for minute := 1; minute < 60; minute++ {
		clk.advance(time.Minute)
		before, _ := f.counts()
		wantOK(t, c)
		if after, _ := f.counts(); after > before {
			at = append(at, minute)
		}
	}
	if len(at) != 2 || at[1]-at[0] < 16 {
		t.Errorf("refused after %v minutes", at)
	}
	clk.advance(time.Minute)
	if err := get(c, "secret/ok"); !errors.Is(err, ErrLogin) {
		t.Errorf("without a token: %v", err)
	}
}

func TestLoginGate(t *testing.T) {
	f, c, _ := newFake(t)
	closed := errors.New("not now")
	gate := closed
	var results []error
	c.gate = func(context.Context) (func(error), error) {
		return func(err error) { results = append(results, err) }, gate
	}
	if err := get(c, "secret/ok"); !errors.Is(err, closed) {
		t.Errorf("got %v", err)
	}
	wantCounts(t, f, 0, 0)
	gate = nil
	f.loginFail = func(w http.ResponseWriter) bool { vaultError(w, 400, "no"); return true }
	for range 2 { // the gate alone decides how soon
		if err := get(c, "secret/ok"); !errors.Is(err, ErrLogin) {
			t.Errorf("got %v", err)
		}
	}
	wantCounts(t, f, 2, 0)
	f.loginFail = func(w http.ResponseWriter) bool { vaultError(w, 503, "sealed"); return true }
	if err := get(c, "secret/ok"); !Unavailable(err) {
		t.Errorf("got %v", err)
	}
	f.loginFail = nil
	wantOK(t, c)
	if len(results) != 4 || !errors.Is(results[0], ErrLogin) || results[3] != nil {
		t.Errorf("results %v", results)
	}
}

func TestErrorsAreShort(t *testing.T) {
	answer := make([]string, 5000)
	for i := range answer {
		answer[i] = strings.Repeat("x", 2000)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": answer})
	}))
	defer srv.Close()
	// A server that does not speak HTTP is quoted too.
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	go func() {
		conn, err := raw.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, strings.Repeat("y", 4000)+"\r\n\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}()
	for _, address := range []string{srv.URL, "http://" + raw.Addr().String()} {
		err := get(mustNew(t, Config{Address: address, AllowHTTP: true, Token: "t0ken"}), "x")
		if err == nil || len(err.Error()) > 2000 || !Unavailable(err) {
			t.Errorf("%s: %d bytes, unavailable %v", address, len(fmt.Sprint(err)), Unavailable(err))
		}
	}
}

func TestUnavailable(t *testing.T) {
	refused := &url.Error{Op: "Get", Err: errors.New("connection refused")}
	untrusted := &url.Error{Op: "Get", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}
	for err, want := range map[error]struct{ unavailable, down bool }{
		&Error{Status: 503}: {true, true}, &Error{Status: 500}: {true, false}, &Error{Status: 504}: {true, false}, &Error{Status: 429}: {true, false},
		&Error{Status: 403}: {}, &Error{Status: 404}: {}, errors.New("other"): {},
		context.DeadlineExceeded: {true, true}, io.ErrUnexpectedEOF: {true, true}, refused: {true, true}, untrusted: {true, false},
	} {
		err = fmt.Errorf("wrapped: %w", err)
		if Unavailable(err) != want.unavailable || Down(err) != want.down {
			t.Errorf("%v: unavailable %v, down %v", err, Unavailable(err), Down(err))
		}
	}
	// A server that stops in the middle of its answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := mustNew(t, Config{Address: srv.URL, AllowHTTP: true, Token: "t0ken"})
	c.http.Timeout = 50 * time.Millisecond
	if err := get(c, "x"); !Down(err) {
		t.Errorf("stalled: %v", err)
	}
}

func TestClient_outgoing(t *testing.T) {
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer srv.Close()
	for address, policy := range map[string]outgoing.Policy{
		srv.URL:                  {Private: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		"http://169.254.169.254": {},
	} {
		err := get(mustNew(t, Config{Address: address, AllowHTTP: true, Token: "t", Outgoing: policy}), "secret/ok")
		if err == nil || asked || !Down(err) {
			t.Fatalf("%s: got %v", address, err)
		}
		// Only administrators and the log get to know why.
		if text := domain.WithoutDetails(err.Error()); text != notReached || !strings.Contains(err.Error(), "allowed") && !strings.Contains(err.Error(), outgoing.EnvPrivateNetworks) {
			t.Errorf("%s: got %v", address, err)
		}
	}
}
