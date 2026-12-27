package sqlstore

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// timeFormat has a fixed width, so that stored times also compare correctly as text.
const timeFormat = "2006-01-02T15:04:05.000000000Z07:00"

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	return time.Parse(time.RFC3339Nano, s)
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func nullTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func nullMillis(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

func nullInt(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}

func nullID(id *uuid.UUID) sql.NullString {
	if id == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: id.String(), Valid: true}
}

// optionalID writes no ID as empty text.
func optionalID(id *uuid.UUID) string { return nullID(id).String }

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func fromNullMillis(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMillis(v.Int64)
	return &t
}

func fromNullInt(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

// reader parses stored text values and remembers the first error.
type reader struct{ err error }

func (r *reader) fail(err error) {
	if r.err == nil && err != nil {
		r.err = fmt.Errorf("stored value: %w", err)
	}
}

// named says which row the first error is about.
func (r *reader) named(kind, id string) error {
	if r.err == nil {
		return nil
	}
	return fmt.Errorf("%s %s: %w", kind, id, r.err)
}

func (r *reader) id(s string) uuid.UUID {
	id, err := uuid.Parse(s)
	r.fail(err)
	return id
}

func (r *reader) nullID(s sql.NullString) *uuid.UUID {
	if !s.Valid {
		return nil
	}
	id := r.id(s.String)
	return &id
}

func (r *reader) optionalID(s string) *uuid.UUID { return r.nullID(nullString(s)) }

func (r *reader) time(s string) time.Time {
	t, err := parseTime(s)
	r.fail(err)
	return t
}

func (r *reader) nullTime(s sql.NullString) *time.Time {
	if s.String == "" {
		return nil
	}
	t, err := parseTime(s.String)
	if err != nil {
		r.fail(err)
		return nil
	}
	return &t
}

func (r *reader) json(s string, v any) {
	if s != "" {
		r.fail(json.Unmarshal([]byte(s), v))
	}
}
