package audit

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Logger records domain audit events and mirrors key fields onto the active span.
type Logger struct {
	Repo port.AuditRepository
}

func (l *Logger) Log(ctx context.Context, ev domain.AuditEvent) error {
	if l == nil || l.Repo == nil {
		return nil
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("audit."+string(ev.Action),
			trace.WithAttributes(
				attribute.String("audit.actor", ev.Actor),
				attribute.String("audit.resource_type", ev.ResourceType),
				attribute.String("audit.resource_id", ev.ResourceID),
			))
	}
	return l.Repo.Append(ctx, &ev)
}
