package jobs

import (
	"encoding/json"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// A job whose worker died in its last attempt fails without its handler.
func TestWorker_countsInterruptedJob(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	if err := telemetry.UseMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telemetry.UseMeterProvider(noop.NewMeterProvider()) }()
	st := testStore(t)
	j := enqueue(t, st, 1)
	j.Attempts = 2
	NewWorker(st, map[domain.JobKind]Handler{}).run(t.Context(), j)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	if text, _ := json.Marshal(rm); !strings.Contains(string(text), "cert_herder.job.duration") || !strings.Contains(string(text), `"failed"`) {
		t.Errorf("not counted: %s", text)
	}
}
