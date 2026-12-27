package metrics

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/renewal"
)

// stuck is a database that does not answer.
type stuck struct {
	Source
	asked int
}

func (s *stuck) AllCertificateStats(ctx context.Context) (domain.CertificateStatsSnapshot, error) {
	s.asked++
	<-ctx.Done()
	return domain.CertificateStatsSnapshot{}, ctx.Err()
}

func TestReader_sharesFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := &stuck{}
		r := &reader{source: db}
		began := time.Now()
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if _, err := r.read(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("got %v", err)
				}
			})
		}
		wg.Wait()
		_, _ = r.read(t.Context())
		if took := time.Since(began); took != readTimeout || db.asked != 1 {
			t.Errorf("took %s, asked %d times", took, db.asked)
		}
		time.Sleep(maxAge)
		if _, _ = r.read(t.Context()); db.asked != 2 {
			t.Error("did not try again later")
		}
	})
}

type broken struct{ Source }

func (broken) AllCertificateStats(context.Context) (domain.CertificateStatsSnapshot, error) {
	return domain.CertificateStatsSnapshot{}, errors.New("no database")
}

// The periodic reader exports nothing at all if collecting returns an error.
func TestObserve_failureDoesNotStopOthers(t *testing.T) {
	var reported []string
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { reported = append(reported, err.Error()) }))
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	defer otel.SetMeterProvider(noop.NewMeterProvider())
	defer Observe(broken{}, renewal.Policy{})()
	c, err := otel.Meter("test").Int64Counter("other")
	if err != nil {
		t.Fatal(err)
	}
	c.Add(t.Context(), 1)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil || len(rm.ScopeMetrics) != 1 {
		t.Errorf("%v, %+v", err, rm)
	}
	if len(reported) != 1 || !strings.Contains(reported[0], "no database") {
		t.Errorf("reported %q", reported)
	}
}
