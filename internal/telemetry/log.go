package telemetry

import (
	"context"
	"encoding"
	"log/slog"
	"reflect"
	"time"

	"go.opentelemetry.io/otel/trace"
)

// WithTraceIDs adds trace_id and span_id to records logged with a context that belongs to a trace.
func WithTraceIDs(h slog.Handler) slog.Handler { return traceIDs{h} }

type traceIDs struct{ slog.Handler }

func (h traceIDs) Handle(ctx context.Context, r slog.Record) error {
	if c := trace.SpanContextFromContext(ctx); c.IsValid() {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", c.TraceID().String()), slog.String("span_id", c.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDs) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDs{h.Handler.WithAttrs(attrs)}
}
func (h traceIDs) WithGroup(name string) slog.Handler { return traceIDs{h.Handler.WithGroup(name)} }

// ExportLogs sends whatever the default logger writes to h as well.
func ExportLogs(h slog.Handler) {
	local := slog.Default().Handler()
	slog.SetDefault(slog.New(slog.NewMultiHandler(local, exported{h, local})))
}

// exported handles what local handles, and writes values as text like the JSON log does. The bridge itself
// turns an ID into a list of numbers, and does not know our string types.
type exported struct {
	slog.Handler
	local slog.Handler
}

func (h exported) Enabled(ctx context.Context, l slog.Level) bool { return h.local.Enabled(ctx, l) }

func (h exported) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool { out.AddAttrs(plain(a)); return true })
	return h.Handler.Handle(ctx, out)
}

func (h exported) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = plain(a)
	}
	return exported{h.Handler.WithAttrs(out), h.local}
}

func (h exported) WithGroup(name string) slog.Handler {
	return exported{h.Handler.WithGroup(name), h.local}
}

func plain(a slog.Attr) (out slog.Attr) {
	defer func() {
		if recover() != nil {
			out = slog.String(a.Key, "(cannot be written)")
		}
	}()
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindTime:
		return slog.String(a.Key, v.Time().Format(time.RFC3339Nano))
	case slog.KindAny:
		if p := reflect.ValueOf(v.Any()); p.Kind() == reflect.Pointer && p.IsNil() {
			return slog.String(a.Key, "<nil>")
		}
		switch x := v.Any().(type) {
		case error: // the bridge has attributes for these
		case encoding.TextMarshaler:
			if text, err := x.MarshalText(); err == nil {
				return slog.String(a.Key, string(text))
			}
		default:
			if s := reflect.ValueOf(x); s.Kind() == reflect.String {
				return slog.String(a.Key, s.String())
			}
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}
