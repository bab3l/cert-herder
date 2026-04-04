package sqlstore

import "testing"

func TestStore_rebind(t *testing.T) {
	t.Parallel()
	sqlite := New(nil, dialectSQLite)
	if got := sqlite.rebind(`SELECT * FROM t WHERE a = ? AND b = ?`); got != `SELECT * FROM t WHERE a = ? AND b = ?` {
		t.Fatalf("sqlite: %q", got)
	}
	pg := New(nil, dialectPostgres)
	if got := pg.rebind(`SELECT * FROM t WHERE a = ? AND b = ?`); got != `SELECT * FROM t WHERE a = $1 AND b = $2` {
		t.Fatalf("postgres: %q", got)
	}
	if got := pg.rebind(`?`); got != `$1` {
		t.Fatalf("single: %q", got)
	}
}
