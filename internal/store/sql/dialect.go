package sqlstore

import (
	"strconv"
	"strings"
)

// rebind converts "?" placeholders to PostgreSQL "$n" form. SQLite uses "?" as-is.
func (s *Store) rebind(q string) string {
	if s.dialect != dialectPostgres {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 8)
	n := 1
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			n++
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

const (
	dialectSQLite   = "sqlite"
	dialectPostgres = "postgres"
)
