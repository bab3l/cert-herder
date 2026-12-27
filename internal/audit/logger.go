package audit

import (
	"context"
	"log/slog"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/port"
)

// Logger records domain audit events and mirrors key fields onto the active span.
type Logger struct {
	Repo port.AuditRepository
}

// Log stores the event in the tenant's audit log. It also reports failures itself, because most
// callers cannot undo what they are recording.
func (l *Logger) Log(ctx context.Context, tenant domain.TenantID, ev domain.AuditEvent) error {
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
	err := l.Repo.Append(ctx, tenant, &ev)
	if err != nil {
		slog.ErrorContext(ctx, "write audit event", "action", ev.Action, "tenant_id", tenant, "resource_id", ev.ResourceID, "error", err)
	}
	return err
}
