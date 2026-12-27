package sqlstore

import (
	"context"
	"database/sql"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen"
	"github.com/cert-herder/cert-herder/internal/telemetry"
)

// tracedDB makes a span for each query, named as sqlc knows it, inside a trace that is recorded. The regular
// searches for work belong to none. The span of a query for rows ends when the first can be read.
type tracedDB struct {
	sqlcgen.DBTX
	dialect string
}

func (t tracedDB) start(ctx context.Context, q string) (context.Context, func(error)) {
	if !trace.SpanFromContext(ctx).IsRecording() {
		return ctx, func(error) {}
	}
	system := t.dialect
	if system == dialectPostgres {
		system = "postgresql"
	}
	name := queryName(q)
	return telemetry.Start(ctx, "db "+name, attribute.String("db.system.name", system), attribute.String("db.query.summary", name))
}

// queryName reads the comment that sqlc puts before each query.
func queryName(q string) string {
	if rest, ok := strings.CutPrefix(q, "-- name: "); ok {
		name, _, _ := strings.Cut(rest, " ")
		return name
	}
	return "other"
}

func (t tracedDB) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	ctx, end := t.start(ctx, q)
	r, err := t.DBTX.ExecContext(ctx, q, args...)
	end(err)
	return r, err
}

func (t tracedDB) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	ctx, end := t.start(ctx, q)
	rows, err := t.DBTX.QueryContext(ctx, q, args...)
	end(err)
	return rows, err
}

func (t tracedDB) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	ctx, end := t.start(ctx, q)
	row := t.DBTX.QueryRowContext(ctx, q, args...)
	end(row.Err())
	return row
}
