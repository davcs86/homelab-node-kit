// Package store opens a service's database as one writer and a read-only pool.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/davcs86/homelab-node-kit/go/health"
	"github.com/davcs86/homelab-node-kit/go/store/sqlite"
)

// Config selects and locates the database.
type Config struct {
	// Driver is the driver's name: sqlite.
	Driver string
	// DSN for sqlite is the database file's path; empty means <DataDir>/<Name>.db.
	DSN     string
	DataDir string
	Name    string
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
	default:
		return nil, fmt.Errorf("store: unknown driver %q", cfg.Driver)
	}
}

// Writer is the one connection that writes; a transaction on it holds the write lock until it ends.
func (db *DB) Writer() *sql.DB { return db.w }

// Reader is the read-only pool.
func (db *DB) Reader() *sql.DB { return db.r }

// Dialect is the SQL dialect of the open database: sqlite.
func (db *DB) Dialect() string { return db.dialect }

// Close closes the reader pool and the writer.
func (db *DB) Close() error { return errors.Join(db.r.Close(), db.w.Close()) }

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
