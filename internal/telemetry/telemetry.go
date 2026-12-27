// Package telemetry exports traces, metrics and logs with OpenTelemetry. docs/telemetry.md describes
// everything that is recorded.
//
// The functions here take only fixed texts and values that are known to be harmless. Never give them error
// texts, URLs or paths: these can hold secrets. Errors are recorded by their type.
package telemetry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	promexporter "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/cert-herder/cert-herder/internal/version"
)

const (
	scope           = "cert-herder"
	shutdownTimeout = 5 * time.Second
	otlpPrefix      = "OTEL_EXPORTER_OTLP_"
)

// Setup starts the exports that the standard OTEL_* variables ask for, and what [MetricsHandler] serves. A
// signal is exported if it has an endpoint or an exporter is named for it; without any, nothing leaves the
// process. The returned function sends what is left, for at most a few seconds.
//
// Exporting happens in the background. While a collector is down, what does not fit in the queues is lost.
func Setup(ctx context.Context) (shutdown func(context.Context) error, err error) {
	disabled := strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true")
	traces, metrics, logs := !disabled && exports("TRACES"), !disabled && exports("METRICS"), !disabled && exports("LOGS")
	if traces || metrics || logs {
		if err := checkEnvironment(); err != nil {
			return nil, err
		}
	}
	local := slog.Default()
	otel.SetErrorHandler(&errorReporter{log: local})
	otel.SetLogger(logr.FromSlogHandler(local.Handler()))

	res, err := newResource(ctx)
	if err != nil {
		return nil, fmt.Errorf("resource attributes: %w", err)
	}
	var s stopper
	defer func() {
		if err != nil {
			_ = s.stop(ctx)
		}
	}()

	registry := prometheus.NewRegistry()
	scrape, err := promexporter.New(promexporter.WithRegisterer(registry), promexporter.WithoutScopeInfo(), promexporter.WithoutTargetInfo())
	if err != nil {
		return nil, err
	}
	metricOptions := []sdkmetric.Option{sdkmetric.WithResource(res), sdkmetric.WithReader(scrape)}
	if metrics {
		reader, err := autoexport.NewMetricReader(ctx)
		if err != nil {
			return nil, fmt.Errorf("export metrics: %w", err)
		}
		metricOptions = append(metricOptions, sdkmetric.WithReader(reader))
	}
	mp := sdkmetric.NewMeterProvider(metricOptions...)
	s.add(mp.Shutdown)

	otel.SetTextMapPropagator(propagation.TraceContext{})
	if traces {
		exporter, err := autoexport.NewSpanExporter(ctx)
		if err != nil {
			return nil, fmt.Errorf("export traces: %w", err)
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithResource(res))
		s.add(tp.Shutdown)
		otel.SetTracerProvider(tp)
	}
	if logs {
		exporter, err := autoexport.NewLogExporter(ctx)
		if err != nil {
			return nil, fmt.Errorf("export logs: %w", err)
		}
		lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)), sdklog.WithResource(res))
		s.add(lp.Shutdown)
		ExportLogs(otelslog.NewHandler(scope, otelslog.WithLoggerProvider(lp)))
	}
	if err := UseMeterProvider(mp); err != nil {
		return nil, err
	}
	scraped.Store(registry)
	local.Info("telemetry", "export_traces", traces, "export_metrics", metrics, "export_logs", logs)
	return s.stop, nil
}

// exports reports whether a signal is to be exported. The specification's default, a collector on this
// machine, would make every installation without one report errors.
func exports(signal string) bool {
	switch os.Getenv("OTEL_" + signal + "_EXPORTER") {
	case "none":
		return false
	case "":
		return os.Getenv(otlpPrefix+"ENDPOINT") != "" || os.Getenv(otlpPrefix+signal+"_ENDPOINT") != ""
	}
	return true
}

// checkEnvironment finds mistakes that the SDK would only log before it goes on with another collector or
// other trusted certificates.
func checkEnvironment() error {
	for _, signal := range []string{"", "TRACES_", "METRICS_", "LOGS_"} {
		name := otlpPrefix + signal + "ENDPOINT"
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("%s must be a URL: https://host:port, or http://host:port to send without encryption; "+
					"for a collector that expects gRPC, usually at port 4317, also set %sPROTOCOL=grpc", name, otlpPrefix)
			}
		}
		if err := checkCertificates(otlpPrefix + signal); err != nil {
			return err
		}
	}
	return nil
}

func checkCertificates(prefix string) error {
	file := func(name string) string { return strings.TrimSpace(os.Getenv(prefix + name)) }
	if path := file("CERTIFICATE"); path != "" {
		text, err := os.ReadFile(path) // #nosec G304 G703 -- path set by the operator
		if err != nil {
			return fmt.Errorf("%sCERTIFICATE: %w", prefix, err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(text) {
			return fmt.Errorf("%sCERTIFICATE: no certificate in PEM format in %s", prefix, path)
		}
	}
	cert, key := file("CLIENT_CERTIFICATE"), file("CLIENT_KEY")
	if cert == "" && key == "" {
		return nil
	}
	if cert == "" || key == "" {
		return fmt.Errorf("%sCLIENT_CERTIFICATE and %sCLIENT_KEY must be set together", prefix, prefix)
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return fmt.Errorf("%sCLIENT_CERTIFICATE and _CLIENT_KEY: %w", prefix, err)
	}
	return nil
}

func newResource(ctx context.Context) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		attribute.String("service.name", "cert-herder"),
		attribute.String("service.version", version.Version),
		// Tells replicas apart, and the counters of a process from those after a restart.
		attribute.String("service.instance.id", uuid.NewString()),
	}
	return resource.New(ctx, resource.WithAttributes(attrs...), resource.WithHost(), resource.WithTelemetrySDK(), resource.WithFromEnv())
}

// stopper shuts everything down at the same time, so that one that hangs leaves the others their chance.
type stopper struct{ all []func(context.Context) error }

func (s *stopper) add(f func(context.Context) error) { s.all = append(s.all, f) }

func (s *stopper) stop(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, shutdownTimeout)
	defer cancel()
	results := make(chan error, len(s.all))
	for _, f := range s.all {
		go func() { results <- f(ctx) }()
	}
	var errs []error
	for range s.all {
		select {
		case err := <-results:
			errs = append(errs, err)
		case <-ctx.Done():
			return errors.Join(append(errs, ctx.Err())...)
		}
	}
	return errors.Join(errs...)
}

// errorReporter logs the SDK's errors, such as failed exports, but not each of them. It uses only the local
// log: exporting them would cause more.
type errorReporter struct {
	log     *slog.Logger
	mu      sync.Mutex
	last    time.Time
	dropped int
}

func (r *errorReporter) Handle(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.last) < time.Minute {
		r.dropped++
		return
	}
	r.log.Warn("telemetry", "error", err, "errors_not_logged", r.dropped)
	r.last, r.dropped = time.Now(), 0
}

var scraped atomic.Pointer[prometheus.Registry]

// MetricsHandler serves the metrics in Prometheus format, once [Setup] was called.
func MetricsHandler() http.Handler {
	return promhttp.HandlerFor(prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
		if r := scraped.Load(); r != nil {
			return r.Gather()
		}
		return nil, nil
	}), promhttp.HandlerOpts{})
}
