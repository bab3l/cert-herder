//go:build integration

package telemetry

import (
	"testing"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
)

func TestIntegration_OTLPExport(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4317")
	// Jaeger takes only traces.
	stop, err := setup(t, map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:4317", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"})
	if err != nil {
		t.Fatal(err)
	}
	_, end := Start(t.Context(), "integration-span")
	end(nil)
	if err := stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}
