package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// OTLPExporterFactory builds trace and metric exporters for an OTLP endpoint.
// Production code uses [GRPCFactory]; tests may substitute fakes or no-op exporters.
type OTLPExporterFactory interface {
	NewTraceExporter(ctx context.Context, endpoint string) (sdktrace.SpanExporter, error)
	NewMetricExporter(ctx context.Context, endpoint string) (sdkmetric.Exporter, error)
}

type grpcOTLPFactory struct{}

// NewTraceExporter returns an OTLP/gRPC span exporter (insecure).
func (grpcOTLPFactory) NewTraceExporter(ctx context.Context, endpoint string) (sdktrace.SpanExporter, error) {
	return otlptracegrpc.New(ctx, otlptracegrpc.WithEndpoint(endpoint), otlptracegrpc.WithInsecure())
}

// NewMetricExporter returns an OTLP/gRPC metric exporter (insecure).
func (grpcOTLPFactory) NewMetricExporter(ctx context.Context, endpoint string) (sdkmetric.Exporter, error) {
	return otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithEndpoint(endpoint), otlpmetricgrpc.WithInsecure())
}

// GRPCFactory returns the default factory used when Setup's factory argument is nil:
// OTLP/gRPC exporters with WithInsecure.
func GRPCFactory() OTLPExporterFactory {
	return grpcOTLPFactory{}
}
