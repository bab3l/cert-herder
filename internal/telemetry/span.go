package telemetry

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// Start begins a span. The returned function ends it with the result; calling it again does nothing.
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, func(error)) {
	return start(ctx, name, trace.SpanKindInternal, attrs)
}

func start(ctx context.Context, name string, kind trace.SpanKind, attrs []attribute.KeyValue) (context.Context, func(error)) {
	ctx, span := otel.Tracer(scope).Start(ctx, name, trace.WithSpanKind(kind))
	if !span.IsRecording() {
		return ctx, func(error) {}
	}
	span.SetAttributes(attrs...)
	return ctx, func(err error) {
		if err != nil {
			Failed(span, err)
		}
		span.End()
	}
}

// Failed marks a span as failed, without the error's text.
func Failed(span trace.Span, err error) {
	span.SetAttributes(attribute.String("error.type", errorType(err)))
	span.SetStatus(codes.Error, "")
}

// StatusError is an HTTP status that means failure.
type StatusError int

func (e StatusError) Error() string { return "status " + strconv.Itoa(int(e)) }

// errorType says what went wrong without quoting the error's text.
func errorType(err error) string {
	var status StatusError
	var aws interface{ ErrorCode() string }
	var postgres interface{ SQLState() string }
	var timeout interface{ Timeout() bool }
	switch {
	case errors.As(err, &status):
		return strconv.Itoa(int(status))
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &aws):
		return code(aws.ErrorCode())
	case errors.As(err, &postgres):
		return "SQLSTATE " + code(postgres.SQLState())
	}
	for {
		inner := errors.Unwrap(err)
		if inner == nil {
			return fmt.Sprintf("%T", err)
		}
		err = inner
	}
}

// code accepts only what looks like an error code, because the other side chose it.
func code(s string) string {
	odd := func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_'
	}
	if s == "" || len(s) > 64 || strings.ContainsFunc(s, odd) {
		return "other"
	}
	return s
}
