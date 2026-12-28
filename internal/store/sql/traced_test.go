package sqlstore

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/cert-herder/cert-herder/internal/domain"
)

func TestTracedDB(t *testing.T) {
	s := openTestDB(t)
	spans := tracetest.NewSpanRecorder()
	before := otel.GetTracerProvider()
	defer otel.SetTracerProvider(before)
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))

	if _, err := s.ListCertificates(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(spans.Started()); n != 0 {
		t.Errorf("%d spans outside a trace", n)
	}
	ctx, parent := otel.Tracer("test").Start(t.Context(), "parent")
	c := &domain.Certificate{Name: "secret-name", ProviderKind: domain.ProviderKindManual, Domains: []string{"x.test"}, Status: domain.StatusDraft}
	if err := s.CreateCertificate(ctx, c); err != nil {
		t.Fatal(err)
	}
	parent.End()
	var names []string
	for _, span := range spans.Ended() {
		names = append(names, span.Name())
		for _, a := range span.Attributes() {
			if v := a.Value.AsString(); v != "sqlite" && "db "+v != span.Name() {
				t.Errorf("%s has %s=%s", span.Name(), a.Key, v)
			}
		}
	}
	if !slices.Contains(names, "db InsertCertificate") {
		t.Errorf("spans %v", names)
	}
}

func TestStore_countsForMetrics(t *testing.T) { checkCounts(t, openTestDB(t)) }

func checkCounts(t *testing.T, s testStore) {
	const day = 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Millisecond)
	first := now.Add(40 * day)
	past := now.Add(-time.Hour)
	for name, c := range map[string]struct {
		kind    domain.ProviderKind
		expires time.Time
		sunset  *time.Time
	}{
		"a": {domain.ProviderKindACME, first, nil}, "b": {domain.ProviderKindInternal, now.Add(50 * day), nil},
		"c": {domain.ProviderKindACME, now.Add(60 * day), &past},
	} {
		cert := &domain.Certificate{Name: "count-" + name, ProviderKind: c.kind, Domains: []string{"x.test"}, Status: domain.StatusIssued, RenewalEnabled: true, SunsetAt: c.sunset}
		if err := s.CreateCertificate(t.Context(), cert); err != nil {
			t.Fatal(err)
		}
		if err := s.InsertCertificateVersion(t.Context(), &domain.CertificateVersion{CertificateID: cert.ID, NotAfter: c.expires}); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.CountByExpiry(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(counts, func(a, b domain.ExpiryCount) int { return int(b.Total - a.Total) })
	if len(counts) != 2 || counts[0].In != "30-90d" || !counts[0].Automatic || counts[0].Total != 2 || !counts[0].First.Equal(first) ||
		counts[1].Automatic || counts[1].Total != 1 {
		t.Errorf("by expiry: %+v", counts)
	}

	for _, at := range []time.Time{now.Add(-time.Minute), now.Add(-time.Hour), now.Add(time.Hour)} {
		if err := s.EnqueueJob(t.Context(), &domain.Job{Kind: domain.JobCertRenew, SubjectID: uuid.New(), RunAt: at, MaxAttempts: 1}); err != nil {
			t.Fatal(err)
		}
	}
	due, err := s.CountDueJobs(t.Context(), now)
	if err != nil || len(due) != 1 || due[0].Total != 2 || !due[0].Since.Equal(now.Add(-time.Hour)) {
		t.Errorf("due: %+v %v", due, err)
	}
}
