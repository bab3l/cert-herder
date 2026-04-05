package sqlstore

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jmoiron/sqlx"
	"github.com/pressly/goose/v3"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

const (
	dialectSQLite   = "sqlite"
	dialectPostgres = "postgres"
)

// Open returns a sqlx handle for sqlite or postgres.
func Open(driver, dsn string) (*sqlx.DB, error) {
	switch driver {
	case dialectSQLite:
		db, err := sqlx.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		return db, nil
	case dialectPostgres:
		return sqlx.Open("pgx", dsn)
	default:
		return nil, fmt.Errorf("unsupported sql driver %q", driver)
	}
}

// Migrate applies embedded goose migrations.
func Migrate(ctx context.Context, db *sqlx.DB, driver string) error {
	sub, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		return err
	}
	goose.SetBaseFS(sub)
	defer goose.SetBaseFS(nil)
	d := "sqlite3"
	if driver == dialectPostgres {
		d = "postgres"
	}
	if err := goose.SetDialect(d); err != nil {
		return err
	}
	return goose.UpContext(ctx, db.DB, ".")
}
