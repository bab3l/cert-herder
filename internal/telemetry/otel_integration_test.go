//go:build integration

package telemetry_test

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/cert-herder/cert-herder/internal/integrationtests"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

func TestIntegration_OTLPExport(t *testing.T) {
	integrationtests.SkipUnlessEnabled(t)
	integrationtests.RequireTCP(t, "tcp", "127.0.0.1:4317")

	ctx := context.Background()
	shutdown, err := telemetry.Setup(ctx, "cert-herder-integration", "127.0.0.1:4317", telemetry.GRPCFactory())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
	})

	tr := otel.Tracer("integration")
	_, span := tr.Start(ctx, "integration-span")
	span.End()

	time.Sleep(300 * time.Millisecond)
}
