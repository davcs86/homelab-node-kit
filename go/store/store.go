// Package store opens a service's database, SQLite or PostgreSQL, and holds what differs between the two
// beyond schema: locking, error classes and the health probe. Queries use $1-style parameters on both.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/davcs86/homelab-node-kit/go/health"
	"github.com/davcs86/homelab-node-kit/go/store/postgres"
	"github.com/davcs86/homelab-node-kit/go/store/sqlite"
)

// DefaultMaxConns caps a PostgreSQL pool when Config.MaxConns is 0.
const DefaultMaxConns = 4

// Config selects and locates the database.
type Config struct {
	// Driver is the driver's name: sqlite or postgres.
	Driver string
	// DSN for sqlite is the database file's path; empty means <DataDir>/<Name>.db. For postgres it is the
	// connection string, a secret that no error holds.
	DSN     string
	DataDir string
	Name    string
	// MaxConns caps the postgres pool; 0 means DefaultMaxConns. sqlite ignores it.
	MaxConns int
}

// DB is an open database.
type DB struct {
	dialect   string
	w, r      *sql.DB
	checkStmt string
}

// Open opens the database cfg names; an unknown driver is an error naming it.
func Open(ctx context.Context, cfg Config) (*DB, error) {
	switch cfg.Driver {
	case "sqlite":
		path := cfg.DSN
		if path == "" {
			if cfg.DataDir == "" || cfg.Name == "" {
				return nil, errors.New("store: sqlite needs a DSN, or a DataDir and a Name")
			}
			path = filepath.Join(cfg.DataDir, cfg.Name+".db")
		}
		w, r, err := sqlite.Open(ctx, path)
		if err != nil {
			return nil, err
		}
		return &DB{dialect: "sqlite", w: w, r: r, checkStmt: "SELECT count(*) FROM sqlite_schema"}, nil
	case "postgres":
		if cfg.DSN == "" {
			return nil, errors.New("store: postgres needs a DSN")
		}
		n := cfg.MaxConns
		if n == 0 {
			n = DefaultMaxConns
		}
		db, err := postgres.Open(ctx, cfg.DSN, n)
		if err != nil {
			return nil, err
		}
		return &DB{dialect: "postgres", w: db, r: db, checkStmt: "SELECT 1"}, nil
	default:
		return nil, fmt.Errorf("store: unknown driver %q", cfg.Driver)
	}
}

// Writer writes. On sqlite it is one connection, and a transaction on it holds the database's write lock until it
// ends; on postgres it is the pool, and transactions run concurrently (LockTx serialises those that must not).
func (db *DB) Writer() *sql.DB { return db.w }

// Reader is the read-only pool on sqlite. On postgres it is the Writer's pool: a read-only session would be
// session state, which PgBouncer's transaction mode does not keep.
func (db *DB) Reader() *sql.DB { return db.r }

// Dialect is the SQL dialect of the open database: sqlite or postgres.
func (db *DB) Dialect() string { return db.dialect }

// Close closes the reader pool and the writer.
func (db *DB) Close() error {
	if db.r == db.w {
		return db.w.Close()
	}
	return errors.Join(db.r.Close(), db.w.Close())
}

// LockTx takes the lock named name inside tx, held until tx ends, so that transactions taking it run one at a
// time. On sqlite the writer's transaction already holds the database's write lock, and it does nothing.
func (db *DB) LockTx(ctx context.Context, tx *sql.Tx, name string) error {
	if db.dialect == "postgres" {
		return postgres.LockTx(ctx, tx, name)
	}
	return nil
}

// ForShare ends a SELECT whose rows must not change until its transaction ends: a concurrent UPDATE waits for
// that transaction, or the SELECT waits for it and re-checks its WHERE. Empty on sqlite, whose writes are serial.
func (db *DB) ForShare() string {
	if db.dialect == "postgres" {
		return " FOR SHARE"
	}
	return ""
}

// IsUniqueViolation reports whether err is a unique or primary-key violation, on either driver.
func IsUniqueViolation(err error) bool {
	return sqlite.IsUniqueViolation(err) || postgres.IsUniqueViolation(err)
}

// Check is a /healthz probe that reads through the reader pool.
func (db *DB) Check() health.Check {
	return health.Check{Name: "store", Func: func(ctx context.Context) error {
		var n int
		if err := db.r.QueryRowContext(ctx, db.checkStmt).Scan(&n); err != nil {
			// Not wrapped: a driver error may carry the DSN or the file's path.
			return errors.New("store: read failed")
		}
		return nil
	}}
}
