package telemetry

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

func resetOTelGlobals(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		otel.SetTracerProvider(tracenoop.NewTracerProvider())
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
	})
}

func TestSetup_DisabledWithoutEndpoint(t *testing.T) {
	shutdown, err := Setup(context.Background(), "test", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSetup_traceExporterError(t *testing.T) {
	f := errTraceFactory{}
	_, err := Setup(context.Background(), "svc", "127.0.0.1:4317", f)
	if err == nil || !errors.Is(err, errTraceBoom) {
		t.Fatalf("got %v", err)
	}
}

func TestSetup_metricExporterError(t *testing.T) {
	f := errMetricFactory{}
	_, err := Setup(context.Background(), "svc", "127.0.0.1:4317", f)
	if err == nil || !errors.Is(err, errMetricBoom) {
		t.Fatalf("got %v", err)
	}
}

func TestSetup_enabledWithNoopExporters(t *testing.T) {
	resetOTelGlobals(t)
	shutdown, err := Setup(context.Background(), "unit-test", "collector:4317", noopOTLPFactory{})
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSetup_shutdownReturnsMetricExporterError(t *testing.T) {
	// Trace batch processor reports exporter Shutdown failures via otel.Handle only;
	// they are not returned from TracerProvider.Shutdown (see OTEL Go batch_span_processor).
	resetOTelGlobals(t)
	shutdown, err := Setup(context.Background(), "unit-test", "collector:4317", flakyMetricShutdownFactory{})
	if err != nil {
		t.Fatal(err)
	}
	err = shutdown(context.Background())
	if err == nil || !errors.Is(err, errShutdownB) {
		t.Fatalf("got %v", err)
	}
}

// --- test doubles ---

var (
	errTraceBoom  = errors.New("trace exporter boom")
	errMetricBoom = errors.New("metric exporter boom")
	errShutdownB  = errors.New("shutdown b")
)

type errTraceFactory struct{}

func (errTraceFactory) NewTraceExporter(context.Context, string) (sdktrace.SpanExporter, error) {
	return nil, fmt.Errorf("%w", errTraceBoom)
}

func (errTraceFactory) NewMetricExporter(context.Context, string) (sdkmetric.Exporter, error) {
	panic("unreachable")
}

type errMetricFactory struct{}

func (errMetricFactory) NewTraceExporter(context.Context, string) (sdktrace.SpanExporter, error) {
	return tracetest.NewNoopExporter(), nil
}

func (errMetricFactory) NewMetricExporter(context.Context, string) (sdkmetric.Exporter, error) {
	return nil, fmt.Errorf("%w", errMetricBoom)
}

type noopOTLPFactory struct{}

func (noopOTLPFactory) NewTraceExporter(context.Context, string) (sdktrace.SpanExporter, error) {
	return tracetest.NewNoopExporter(), nil
}

func (noopOTLPFactory) NewMetricExporter(context.Context, string) (sdkmetric.Exporter, error) {
	return noopMetricExporter{}, nil
}

type noopMetricExporter struct{}

func (noopMetricExporter) Temporality(kind sdkmetric.InstrumentKind) metricdata.Temporality {
	return sdkmetric.DefaultTemporalitySelector(kind)
}

func (noopMetricExporter) Aggregation(sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return sdkmetric.AggregationDefault{}
}

func (noopMetricExporter) Export(context.Context, *metricdata.ResourceMetrics) error { return nil }

func (noopMetricExporter) ForceFlush(context.Context) error { return nil }

func (noopMetricExporter) Shutdown(context.Context) error { return nil }

type flakyMetricShutdownFactory struct{}

func (flakyMetricShutdownFactory) NewTraceExporter(context.Context, string) (sdktrace.SpanExporter, error) {
	return tracetest.NewNoopExporter(), nil
}

func (flakyMetricShutdownFactory) NewMetricExporter(context.Context, string) (sdkmetric.Exporter, error) {
	return flakyMetricExporter{}, nil
}

type flakyMetricExporter struct{}

func (flakyMetricExporter) Temporality(kind sdkmetric.InstrumentKind) metricdata.Temporality {
	return sdkmetric.DefaultTemporalitySelector(kind)
}

func (flakyMetricExporter) Aggregation(sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return sdkmetric.AggregationDefault{}
}

func (flakyMetricExporter) Export(context.Context, *metricdata.ResourceMetrics) error { return nil }

func (flakyMetricExporter) ForceFlush(context.Context) error { return nil }

func (flakyMetricExporter) Shutdown(context.Context) error { return errShutdownB }
