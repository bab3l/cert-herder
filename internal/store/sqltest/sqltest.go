// Package sqltest makes test databases quickly.
package sqltest

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jmoiron/sqlx"
	"modernc.org/sqlite"
)

var template struct {
	sync.Mutex
	db []byte
}

// Migrate has the effect of migrate on an empty SQLite database. It runs migrate only once in each test program
// and then copies the result, because the migrations take most of the time of a small test.
func Migrate(t testing.TB, db *sqlx.DB, migrate func(context.Context, *sqlx.DB, string) error) {
	t.Helper()
	template.Lock()
	defer template.Unlock()
	if template.db == nil {
		if err := migrate(t.Context(), db, "sqlite"); err != nil {
			t.Fatal(err)
		}
		raw(t, db, func(c any) (err error) {
			template.db, err = c.(interface{ Serialize() ([]byte, error) }).Serialize()
			return err
		})
		return
	}
	file := filepath.Join(t.TempDir(), "template.db")
	if err := os.WriteFile(file, template.db, 0o600); err != nil {
		t.Fatal(err)
	}
	raw(t, db, func(c any) error {
		b, err := c.(interface {
			NewRestore(string) (*sqlite.Backup, error)
		}).NewRestore("file:" + file)
		if err != nil {
			return err
		}
		if _, err := b.Step(-1); err != nil {
			_ = b.Finish()
			return err
		}
		return b.Finish()
	})
}

func raw(t testing.TB, db *sqlx.DB, f func(any) error) {
	t.Helper()
	c, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Raw(f); err != nil {
		t.Fatal(err)
	}
}
