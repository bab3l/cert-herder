package app

import (
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/telemetry"
)

var knownMethods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}

// record makes a span, a metric and a log line for each request, except those that only watch the service. It
// names the route instead of the path, which holds what callers put there, such as HTTP-01 tokens. The
// official otelhttp always records the path, and the host that the caller names.
func record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		began, method := time.Now(), r.Method
		if !slices.Contains(knownMethods, method) {
			method = "_OTHER"
		}
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx, span := otel.Tracer("cert-herder").Start(ctx, method, trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		r = r.WithContext(ctx)
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		aborted := true // unless next returns
		defer func() {
			route, status := chi.RouteContext(ctx).RoutePattern(), ww.Status()
			if status == 0 {
				status = http.StatusOK
				if aborted {
					status = http.StatusInternalServerError
				}
			}
			if route == "" {
				route = "none"
			}
			span.SetName(method + " " + route)
			span.SetAttributes(attribute.String("http.request.method", method), attribute.String("http.route", route), attribute.Int("http.response.status_code", status))
			level := slog.LevelInfo
			if status >= 500 || aborted {
				level = slog.LevelWarn
				span.SetStatus(codes.Error, "")
			}
			telemetry.Served(ctx, began, method, route, status)
			attrs := []any{"method", method, "route", route, "status", status, "duration_ms", time.Since(began).Milliseconds()}
			if aborted {
				attrs = append(attrs, "aborted", true)
			}
			slog.Log(ctx, level, "request", attrs...)
		}()
		next.ServeHTTP(ww, r)
		aborted = false
	})
}
