package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Setup configures OpenTelemetry global providers for OTLP export.
// If otlpEndpoint is empty, logging notes that OTEL is disabled and returns a no-op shutdown.
//
// If factory is nil, [GRPCFactory] is used. Tests should pass an explicit factory to avoid gRPC
// and to assert error handling without a collector.
func Setup(ctx context.Context, serviceName, otlpEndpoint string, factory OTLPExporterFactory) (func(context.Context) error, error) {
	if otlpEndpoint == "" {
		slog.Info("OTEL disabled: OTEL_EXPORTER_OTLP_ENDPOINT not set")
		return func(context.Context) error { return nil }, nil
	}
	if factory == nil {
		factory = GRPCFactory()
	}

	res, err := resource.New(ctx, resource.WithAttributes(attribute.String("service.name", serviceName)))
	if err != nil {
		return nil, err
	}

	traceExp, err := factory.NewTraceExporter(ctx, otlpEndpoint)
	if err != nil {
		return nil, fmt.Errorf("otlp trace: %w", err)
	}
	metricExp, err := factory.NewMetricExporter(ctx, otlpEndpoint)
	if err != nil {
		shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = traceExp.Shutdown(shutdownCtx)
		cancel()
		return nil, fmt.Errorf("otlp metric: %w", err)
	}

	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(traceExp), sdktrace.WithResource(res))
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(10*time.Second))),
		sdkmetric.WithResource(res),
	)

	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	otel.SetMeterProvider(mp)

	return func(c context.Context) error {
		ctx, cancel := context.WithTimeout(c, 5*time.Second)
		defer cancel()
		var errs []error
		if err := tp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
		if err := mp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		return nil
	}, nil
}
