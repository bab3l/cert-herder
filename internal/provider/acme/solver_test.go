package acme

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/httpchallenge"
	"github.com/bab3l/cert-herder/internal/outgoing"
	"github.com/bab3l/cert-herder/internal/port"
	"github.com/bab3l/cert-herder/internal/provider/acme/acmetest"
)

// recorder is a DNS solver that keeps records in memory.
type recorder struct {
	mu        sync.Mutex
	records   []string // name and value
	added     int
	onPresent func(ctx context.Context) error
	onCleanUp func()
}

func (r *recorder) Present(ctx context.Context, records []port.DNS01Record) (func(context.Context) error, error) {
	r.mu.Lock()
	for _, rec := range records {
		r.records = append(r.records, rec.FQDN+" "+rec.Value)
	}
	r.added += len(records)
	r.mu.Unlock()
	cleanUp := func(ctx context.Context) error {
		if r.onCleanUp != nil {
			r.onCleanUp()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if at, _ := ctx.Deadline(); time.Until(at) < time.Minute+time.Duration(len(records))*time.Second {
			return errors.New("too little time to clean up")
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.records = slices.DeleteFunc(r.records, func(s string) bool {
			return slices.ContainsFunc(records, func(rec port.DNS01Record) bool { return s == rec.FQDN+" "+rec.Value })
		})
		return nil
	}
	if r.onPresent != nil {
		return cleanUp, r.onPresent(ctx)
	}
	return cleanUp, nil
}

func (r *recorder) check(t *testing.T, added int) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.added != added || len(r.records) != 0 {
		t.Errorf("%d records added, want %d; left behind: %v", r.added, added, r.records)
	}
}

// loopback lets certificates name the CA of a test.
var loopback = outgoing.Policy{CustomACME: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}

func newTestIssuer(r *recorder) *Issuer {
	return &Issuer{DNS: r, Accounts: &memAccounts{}, UserAgent: "test", Outgoing: loopback}
}

func newHTTPIssuer(store port.HTTP01TokenStore) *Issuer {
	return &Issuer{HTTPStore: store, Accounts: &memAccounts{}, Outgoing: loopback}
}

func TestIssuer_apexAndWildcard(t *testing.T) {
	ca, r := acmetest.New(t), &recorder{}
	names := []string{"example.com", "*.example.com", "example.org"}
	got, err := newTestIssuer(r).Issue(t.Context(), ca.Request(names...))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.CertificatePEM) != string(ca.Cert) || len(got.PrivateKeyPEM) == 0 {
		t.Error("not the issued certificate and its key")
	}
	r.check(t, 3)
}

// tokenLog records what is put in a token store.
type tokenLog struct {
	*httpchallenge.MemoryStore
	put []string
}

func (l *tokenLog) Put(ctx context.Context, token, keyAuth string) error {
	l.put = append(l.put, token+" "+keyAuth)
	return l.MemoryStore.Put(ctx, token, keyAuth)
}

func TestIssuer_http01(t *testing.T) {
	ca := acmetest.New(t)
	ca.Kind = "http-01"
	store := &tokenLog{MemoryStore: httpchallenge.NewMemoryStore()}
	req := ca.Request("example.com")
	req.ChallengeType = domain.ChallengeHTTP01
	if _, err := newHTTPIssuer(store).Issue(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if len(store.put) != 1 || !strings.HasPrefix(store.put[0], "token0 token0.") {
		t.Errorf("published %v", store.put)
	}
	if _, ok := store.Get(t.Context(), "token0"); ok {
		t.Error("token left behind")
	}
}

func TestIssuer_validationFails(t *testing.T) {
	ca, r := acmetest.New(t), &recorder{}
	ca.AuthzStatus = "invalid"
	_, err := newTestIssuer(r).Issue(t.Context(), ca.Request("example.com", "*.example.com"))
	if err == nil || !strings.Contains(err.Error(), "*.example.com: the CA rejected") || !strings.Contains(err.Error(), "no TXT record") {
		t.Fatalf("got %v", err)
	}
	r.check(t, 2)
}

// A CA can quote the answer it expected, which must not get into logs and job errors.
func TestIssuer_validationFails_hidesKeyAuthorization(t *testing.T) {
	ca := acmetest.New(t)
	ca.Kind, ca.AuthzStatus, ca.AuthzError = "http-01", "invalid", `got "x", want "token0.{account key}"`
	var logged bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	store := &tokenLog{MemoryStore: httpchallenge.NewMemoryStore()}
	req := ca.Request("example.com")
	req.ChallengeType = domain.ChallengeHTTP01
	_, err := newHTTPIssuer(store).Issue(t.Context(), req)
	var problem *legoacme.ProblemDetails
	if err == nil || !strings.Contains(err.Error(), `want \"token0.[redacted]\"`) && !strings.Contains(err.Error(), `want "token0.[redacted]"`) || !errors.As(err, &problem) {
		t.Fatalf("got %v", err)
	}
	_, thumbprint, _ := strings.Cut(store.put[0], "token0.")
	if len(thumbprint) != 43 || strings.Contains(err.Error()+logged.String(), thumbprint) {
		t.Errorf("%q is in %v or %s", thumbprint, err, &logged)
	}
}

func TestIssuer_presentFails_nothingSubmitted(t *testing.T) {
	ca := acmetest.New(t)
	r := &recorder{onPresent: func(context.Context) error { return errors.New("no configured zone contains bad.org") }}
	_, err := newTestIssuer(r).Issue(t.Context(), ca.Request("example.com", "bad.org"))
	if err == nil || !strings.Contains(err.Error(), "bad.org") {
		t.Fatalf("got %v", err)
	}
	if len(ca.Submitted) != 0 {
		t.Error("submitted a challenge that could not succeed")
	}
	r.check(t, 2)
}

func TestIssuer_cancelled(t *testing.T) {
	for name, setup := range map[string]func(*acmetest.CA, *recorder, context.CancelFunc){
		"while the CA does not answer": func(ca *acmetest.CA, _ *recorder, cancel context.CancelFunc) {
			ca.Hang = "/order"
			time.AfterFunc(100*time.Millisecond, cancel)
		},
		"while publishing": func(_ *acmetest.CA, r *recorder, cancel context.CancelFunc) {
			r.onPresent = func(ctx context.Context) error { cancel(); <-ctx.Done(); return ctx.Err() }
		},
		"while validating": func(ca *acmetest.CA, _ *recorder, cancel context.CancelFunc) {
			ca.AuthzStatus = "processing"
			time.AfterFunc(300*time.Millisecond, cancel)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ca, r := acmetest.New(t), &recorder{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			setup(ca, r, cancel)
			before := runtime.NumGoroutine()
			start := time.Now()
			_, err := newTestIssuer(r).Issue(ctx, ca.Request("example.com"))
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %s to stop", d)
			}
			if ca.FinalizeStarted {
				t.Error("the order went on")
			}
			added := 1
			if ca.Hang != "" {
				added = 0
			}
			r.check(t, added)
			checkGoroutines(t, before)
		})
	}
}

// Once the names are validated the CA may issue, so the certificate must not be thrown away.
func TestIssuer_cancelledAfterValidation_keepsCertificate(t *testing.T) {
	for _, when := range []string{"cleanup", "finalize"} {
		t.Run(when, func(t *testing.T) {
			ca, r := acmetest.New(t), &recorder{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if when == "cleanup" {
				r.onCleanUp = cancel
			} else {
				ca.BeforeFinalize = cancel
			}
			before := runtime.NumGoroutine()
			got, err := newTestIssuer(r).Issue(ctx, ca.Request("example.com"))
			if err != nil || got == nil {
				t.Fatalf("lost the certificate: %v", err)
			}
			if ctx.Err() == nil {
				t.Fatal("not cancelled")
			}
			r.check(t, 1)
			checkGoroutines(t, before)
		})
	}
}

// checkGoroutines allows for the test server's own, one or two per connection.
func checkGoroutines(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines before, %d after:\n%s", before, runtime.NumGoroutine(), buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestIssuer_RenewReplacing(t *testing.T) {
	for _, refused := range []bool{false, true} {
		ca, r := acmetest.New(t), &recorder{}
		ca.RefuseReplaces = refused
		old := ca.Sign([]string{"example.com"}, ca.Key.Public())
		if _, err := newTestIssuer(r).RenewReplacing(t.Context(), ca.Request("example.com"), old); err != nil {
			t.Fatal(err)
		}
		want := []string{"AQID.AIdlQyE"}
		if refused {
			want = append(want, "")
		}
		if !slices.Equal(ca.Replaces, want) {
			t.Errorf("refused %v: orders replaced %q, want %q", refused, ca.Replaces, want)
		}
	}
}
