package telemetry

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// setup calls Setup with only the given variables, and undoes its effects at the end.
func setup(t *testing.T, env map[string]string) (func(context.Context) error, error) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "OTEL_") {
			t.Setenv(name, "")
		}
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() {
		slog.SetDefault(before)
		otel.SetTracerProvider(tracenoop.NewTracerProvider())
	})
	return Setup(t.Context())
}

// collector keeps what it gets over OTLP/HTTP, by path.
type collector struct {
	mu      sync.Mutex
	got     map[string][]byte
	headers map[string]string
}

func (c *collector) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got[r.URL.Path] = append(c.got[r.URL.Path], body...)
	c.headers[r.URL.Path] = r.Header.Get("X-Token")
}

func TestSetup_exportsOverTLS(t *testing.T) {
	c := &collector{got: map[string][]byte{}, headers: map[string]string{}}
	srv := httptest.NewTLSServer(c)
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	stop, err := setup(t, map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL, "OTEL_EXPORTER_OTLP_CERTIFICATE": ca, "OTEL_EXPORTER_OTLP_HEADERS": "x-token=secret",
		"OTEL_RESOURCE_ATTRIBUTES": "deployment.environment.name=lab", "OTEL_SERVICE_NAME": "renamed",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, end := Start(t.Context(), "a-span")
	slog.InfoContext(ctx, "a-record")
	end(nil)
	Imported(ctx, "created")
	if err := stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{"/v1/traces": "a-span", "/v1/metrics": "cert_herder.imports", "/v1/logs": "a-record"} {
		for _, want := range []string{text, "renamed", "lab", "service.instance.id"} {
			if !bytes.Contains(c.got[path], []byte(want)) {
				t.Errorf("%s: no %q", path, want)
			}
		}
		if c.headers[path] != "secret" {
			t.Errorf("%s: header %q", path, c.headers[path])
		}
	}
}

// A collector that never answers must not hold up the service, however much there is to send.
func TestSetup_collectorHangs(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	stop, err := setup(t, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for range 10_000 { // several times the queue
		ctx, end := Start(t.Context(), "s")
		slog.InfoContext(ctx, "r")
		end(nil)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := stop(ctx); err == nil {
		t.Error("nothing was lost?")
	}
}

func TestStop_isBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s stopper
		done := false
		s.add(func(context.Context) error { time.Sleep(time.Hour); return nil })
		s.add(func(context.Context) error { done = true; return nil })
		began := time.Now()
		if err := s.stop(t.Context()); !errors.Is(err, context.DeadlineExceeded) || !done || time.Since(began) != shutdownTimeout {
			t.Errorf("%v after %s, other done: %v", err, time.Since(began), done)
		}
		time.Sleep(time.Hour)
	})
}

func TestSetup_whatIsExported(t *testing.T) {
	const general, traces = "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	for name, tc := range map[string]struct {
		env    map[string]string
		traces bool
	}{
		"nothing set":  {nil, false},
		"endpoint":     {map[string]string{general: "http://127.0.0.1:1"}, true},
		"grpc":         {map[string]string{general: "http://127.0.0.1:1", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}, true},
		"only traces":  {map[string]string{traces: "http://127.0.0.1:1/v1/traces"}, true},
		"only logs":    {map[string]string{"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "http://127.0.0.1:1/v1/logs"}, false},
		"none":         {map[string]string{general: "http://127.0.0.1:1", "OTEL_TRACES_EXPORTER": "none"}, false},
		"SDK disabled": {map[string]string{general: "not a URL", "OTEL_SDK_DISABLED": "true"}, false},
		"not sampled":  {map[string]string{general: "http://127.0.0.1:1", "OTEL_TRACES_SAMPLER": "always_off"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			stop, err := setup(t, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			_, span := otel.Tracer("x").Start(t.Context(), "s")
			if span.IsRecording() != tc.traces {
				t.Errorf("traces: %v", span.IsRecording())
			}
			LoginRefused(t.Context(), "vault")
			w := httptest.NewRecorder()
			MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
			if want := `cert_herder_destination_login_refusals_total{target="vault"} 1`; !strings.Contains(w.Body.String(), want) {
				t.Errorf("/metrics lacks %s: %s", want, w.Body)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_ = stop(ctx) // nobody listens
		})
	}
}

func TestSetup_mistakes(t *testing.T) {
	const endpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	for value, env := range map[string]map[string]string{
		"must be a URL":                 {endpoint: "collector:4317"},
		"PROTOCOL=grpc":                 {endpoint: "127.0.0.1:4317"},
		"METRICS_ENDPOINT must be":      {"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "collector"},
		"OTLP_CERTIFICATE: open /none":  {endpoint: "https://c.test", "OTEL_EXPORTER_OTLP_CERTIFICATE": "/none"},
		"no certificate in PEM":         {endpoint: "https://c.test", "OTEL_EXPORTER_OTLP_CERTIFICATE": junk},
		"must be set together":          {endpoint: "https://c.test", "OTEL_EXPORTER_OTLP_CLIENT_KEY": junk},
		"LOGS_CLIENT_CERTIFICATE and _": {endpoint: "https://c.test", "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": junk, "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY": junk},
		"invalid OTLP protocol":         {endpoint: "https://c.test", "OTEL_EXPORTER_OTLP_PROTOCOL": "carrier-pigeon"},
		"export traces: unknown export": {"OTEL_TRACES_EXPORTER": "zipkin"},
		"resource attributes":           {"OTEL_RESOURCE_ATTRIBUTES": "nonsense"},
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := setup(t, env); err == nil || !strings.Contains(err.Error(), value) {
				t.Errorf("got %v", err)
			}
		})
	}
}

type awsError struct{ error }

func (awsError) ErrorCode() string { return "Throttling" }

type oddError struct{ error }

func (oddError) ErrorCode() string { return "token s.abc" }

func TestErrorType(t *testing.T) {
	secret := errors.New("secret")
	for want, err := range map[string]error{
		"403":                 fmt.Errorf("x: %w", StatusError(403)),
		"timeout":             fmt.Errorf("x: %w", context.DeadlineExceeded),
		"canceled":            context.Canceled,
		"Throttling":          fmt.Errorf("x: %w", awsError{secret}),
		"other":               oddError{secret},
		"*errors.errorString": fmt.Errorf("x: %w", secret),
	} {
		if got := errorType(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

func TestErrorReporter_isQuiet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b bytes.Buffer
		r := &errorReporter{log: slog.New(slog.NewTextHandler(&b, nil))}
		for range 121 {
			r.Handle(errors.New("down"))
			time.Sleep(time.Second)
		}
		if n := strings.Count(b.String(), "\n"); n != 3 || !strings.Contains(b.String(), "errors_not_logged=59") {
			t.Errorf("%d lines: %s", n, &b)
		}
	})
}

func TestWithTraceIDs(t *testing.T) {
	var b bytes.Buffer
	log := slog.New(WithTraceIDs(slog.NewTextHandler(&b, nil))).With("a", 1)
	const trace, span = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
	ctx := propagation.TraceContext{}.Extract(t.Context(), propagation.MapCarrier{"traceparent": "00-" + trace + "-" + span + "-01"})
	log.InfoContext(ctx, "with")
	log.Info("without")
	with, without, _ := strings.Cut(b.String(), "\n")
	if !strings.Contains(with, "a=1 trace_id="+trace+" span_id="+span) || strings.Contains(without, "trace_id") {
		t.Error(b.String())
	}
}

type badMarshaler struct{}

func (badMarshaler) MarshalText() ([]byte, error) { panic("bad") }

func TestExportLogs_neverPanics(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got []slog.Attr
	ExportLogs(keep{&got})
	var at *time.Time
	var err *os.PathError
	slog.Info("m", "at", at, "err", err, "bad", badMarshaler{})
	slog.With("bad", badMarshaler{}).Info("m")
	if s := fmt.Sprint(got); !strings.HasPrefix(s, "[at=<nil> err=<nil> bad=") {
		t.Errorf("%s", s)
	}
}

func TestExportLogs_values(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got []slog.Attr
	ExportLogs(keep{&got})
	type name string
	id := uuid.New()
	slog.Info("m", "id", id, "name", name("n"), "at", time.Unix(0, 0).UTC(), "n", 1)
	slog.Debug("not in the local log either", "x", 1)
	if want := "[id=" + id.String() + " name=n at=1970-01-01T00:00:00Z n=1]"; fmt.Sprint(got) != want {
		t.Errorf("%v, want %s", got, want)
	}
	for _, a := range got[:3] {
		if a.Value.Kind() != slog.KindString {
			t.Errorf("%s is a %s", a.Key, a.Value.Kind())
		}
	}
}

type keep struct{ attrs *[]slog.Attr }

func (keep) Enabled(context.Context, slog.Level) bool { return true }
func (k keep) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool { *k.attrs = append(*k.attrs, a); return true })
	return nil
}
func (k keep) WithAttrs([]slog.Attr) slog.Handler { return k }
func (k keep) WithGroup(string) slog.Handler      { return k }
