package telemetry

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"
)

// instruments are the metrics of what this process does. Those about stored data are in package metrics.
type instruments struct {
	jobs, issuing, deliveries, requests, served metric.Float64Histogram
	loginRefusals, refusals, imports            metric.Int64Counter
}

var current atomic.Pointer[instruments]

func init() {
	if err := use(noop.NewMeterProvider()); err != nil {
		panic(err)
	}
}

// UseMeterProvider makes p receive the metrics. [Setup] does so itself; tests can pass their own.
func UseMeterProvider(p metric.MeterProvider) error {
	otel.SetMeterProvider(p)
	return use(p)
}

func use(p metric.MeterProvider) error {
	m := p.Meter(scope)
	var errs []error
	seconds := func(name, description string, bounds ...float64) metric.Float64Histogram {
		h, err := m.Float64Histogram(name, metric.WithUnit("s"), metric.WithDescription(description), metric.WithExplicitBucketBoundaries(bounds...))
		errs = append(errs, err)
		return h
	}
	count := func(name, description string) metric.Int64Counter {
		c, err := m.Int64Counter(name, metric.WithDescription(description))
		errs = append(errs, err)
		return c
	}
	i := &instruments{
		jobs: seconds("cert_herder.job.duration", "Attempts of background jobs, by kind and result: done, postponed, retry or failed.",
			.01, .05, .25, 1, 5, 15, 60, 300, 900),
		issuing: seconds("cert_herder.issuance.duration", "Orders at a CA, by kind (issue or renew), challenge and result (issued or failed).",
			1, 5, 15, 30, 60, 120, 300, 600, 900),
		deliveries: seconds("cert_herder.delivery.duration", "Requests to a destination, by type, operation (deliver or inspect) and result.",
			.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30),
		requests: seconds("cert_herder.outgoing.request.duration", "Requests to other systems, by target and result, up to the answer's headers.",
			.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30),
		served: seconds("http.server.request.duration", "Requests to this service, by method, route and status.",
			.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30),
		loginRefusals: count("cert_herder.destination.login.refusals", "Logins that a destination refused, by type."),
		refusals:      count("cert_herder.auth.refusals", "Requests refused because of their API key, and refused logins to the web interface, by kind."),
		imports:       count("cert_herder.imports", "Certificates in imports and uploads, by what was done with them."),
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// Counters start at 0, so that alerts on their increase see the first event.
	i.loginRefusals.Add(context.Background(), 0, metric.WithAttributes(attribute.String("target", "vault")))
	for _, kind := range []string{"api_key", "web_login"} {
		i.refusals.Add(context.Background(), 0, metric.WithAttributes(attribute.String("kind", kind)))
	}
	current.Store(i)
	return nil
}

func observe(ctx context.Context, h metric.Float64Histogram, began time.Time, attrs ...attribute.KeyValue) {
	h.Record(ctx, time.Since(began).Seconds(), metric.WithAttributes(attrs...))
}

// JobRan records an attempt of a job.
func JobRan(ctx context.Context, began time.Time, kind, result string) {
	observe(ctx, current.Load().jobs, began, attribute.String("kind", kind), attribute.String("result", result))
}

// Ordered records an order at a CA.
func Ordered(ctx context.Context, began time.Time, kind, challenge string, err error) {
	result := "issued"
	if err != nil {
		result = "failed"
	}
	observe(ctx, current.Load().issuing, began, attribute.String("kind", kind), attribute.String("challenge", challenge), attribute.String("result", result))
}

// Delivered records a request to a destination of the given type.
func Delivered(ctx context.Context, began time.Time, target, operation, result string) {
	observe(ctx, current.Load().deliveries, began, attribute.String("target", target), attribute.String("operation", operation), attribute.String("result", result))
}

// Served records a request to this service.
func Served(ctx context.Context, began time.Time, method, route string, status int) {
	observe(ctx, current.Load().served, began, attribute.String("http.request.method", method), attribute.String("http.route", route),
		attribute.Int("http.response.status_code", status))
}

// LoginRefused counts a login that a destination of the given type refused.
func LoginRefused(ctx context.Context, target string) {
	current.Load().loginRefusals.Add(ctx, 1, metric.WithAttributes(attribute.String("target", target)))
}

// Refused counts a request that was refused because of its API key (api_key), or a login (web_login).
func Refused(ctx context.Context, kind string) {
	current.Load().refusals.Add(ctx, 1, metric.WithAttributes(attribute.String("kind", kind)))
}

// Imported counts a certificate in an import or upload.
func Imported(ctx context.Context, action string) {
	current.Load().imports.Add(ctx, 1, metric.WithAttributes(attribute.String("action", action)))
}

// Request begins a request to another system, with a span and a metric. Both target and operation must be
// among a few fixed values. Nothing about the trace is sent to the other side: public CAs and the servers
// that tenants choose have no use for it.
func Request(ctx context.Context, target, operation string, attrs ...attribute.KeyValue) (context.Context, func(error)) {
	began := time.Now()
	ctx, end := start(ctx, target+" "+operation, trace.SpanKindClient, attrs)
	return ctx, func(err error) {
		end(err)
		result := "ok"
		if err != nil {
			result = "error"
		}
		observe(ctx, current.Load().requests, began, attribute.String("target", target), attribute.String("result", result))
	}
}
