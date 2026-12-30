package audit

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

// Logger records domain audit events and mirrors key fields onto the active span.
type Logger struct {
	Repo port.AuditRepository

	refused refusals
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
	return l.store(ctx, tenant, &ev)
}

func (l *Logger) store(ctx context.Context, tenant domain.TenantID, ev *domain.AuditEvent) error {
	// What happened is recorded even if the client has left or its request has run out of time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := l.Repo.Append(ctx, tenant, ev)
	if err != nil {
		slog.ErrorContext(ctx, "write audit event", "action", ev.Action, "tenant_id", tenant, "resource_id", ev.ResourceID, "error", err)
	}
	return err
}
