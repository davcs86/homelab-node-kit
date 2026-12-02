// Package store opens a service's database, SQLite or PostgreSQL, and holds what differs between the two
// beyond schema: locking, error classes and the health probe. Queries use $1-style parameters on both.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/davcs86/homelab-node-kit/go/health"
	"github.com/davcs86/homelab-node-kit/go/store/sqlite"
)

// DefaultMaxConns caps a PostgreSQL pool when Config.MaxConns is 0. MaxConnsLimit bounds Config.MaxConns: a small
// API needs few, and each connection is a server process shared with every other workload's.
const (
	DefaultMaxConns = 4
	MaxConnsLimit   = 16
)

var (
	// ErrConnectionString refuses a postgres DSN that does not parse, names an unreadable CA file, or lets an
	// attempt to a host that is not loopback or a Unix socket go unauthenticated. It never holds the DSN.
	ErrConnectionString = errors.New("store: the connection string is refused")
	// ErrMaxConns refuses a Config.MaxConns outside 0 to MaxConnsLimit.
	ErrMaxConns = fmt.Errorf("store: the pool maximum must be 0 (the default, %d) to %d", DefaultMaxConns, MaxConnsLimit)
)

// Config selects and locates the database.
type Config struct {
	// Driver is the driver's name: sqlite, or postgres once store/postgres is imported.
	Driver string
	// DSN for sqlite is the database file's path; empty means <DataDir>/<Name>.db. For postgres it is the
	// connection string, a secret that no error holds.
	DSN     string
	DataDir string
	Name    string
	// MaxConns caps the postgres pool; 0 means DefaultMaxConns. sqlite ignores it.
	MaxConns int
}

// Driver is a database driver and what differs in its dialect. sqlite is built in; store/postgres
// registers postgres when imported, so a service links only the driver it uses.
type Driver struct {
	// Open returns the writer and the reader, which may be one pool.
	Open func(ctx context.Context, cfg Config) (writer, reader *sql.DB, err error)
	// LockTx takes the named lock until tx ends; nil when every write transaction is already serial.
	LockTx func(ctx context.Context, tx *sql.Tx, name string) error
	// ForShare is the clause that holds a SELECT's rows until its transaction ends; empty when writes are serial.
	ForShare          string
	IsUniqueViolation func(error) bool
	// Check is the health probe's read.
	Check string
}

var (
	driversMu sync.RWMutex
	drivers   = map[string]Driver{"sqlite": {
		Open:              openSQLite,
		IsUniqueViolation: sqlite.IsUniqueViolation,
		Check:             "SELECT count(*) FROM sqlite_schema",
	}}
)

// Register makes a driver available by name; registering a name twice panics.
func Register(name string, d Driver) {
	driversMu.Lock()
	defer driversMu.Unlock()
	if _, ok := drivers[name]; ok {
		panic("store: driver " + name + " is already registered")
	}
	drivers[name] = d
}

func openSQLite(ctx context.Context, cfg Config) (*sql.DB, *sql.DB, error) {
	path := cfg.DSN
	if path == "" {
		if cfg.DataDir == "" || cfg.Name == "" {
			return nil, nil, errors.New("store: sqlite needs a DSN, or a DataDir and a Name")
		}
		path = filepath.Join(cfg.DataDir, cfg.Name+".db")
	}
	return sqlite.Open(ctx, path)
}

// DB is an open database.
type DB struct {
	dialect string
	driver  Driver
	w, r    *sql.DB
}

// Open opens the database cfg names; an unknown driver is an error naming it.
func Open(ctx context.Context, cfg Config) (*DB, error) {
	driversMu.RLock()
	d, ok := drivers[cfg.Driver]
	driversMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("store: unknown driver %q; a driver other than sqlite is registered by importing its package", cfg.Driver)
	}
	w, r, err := d.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &DB{dialect: cfg.Driver, driver: d, w: w, r: r}, nil
}

// Writer writes. On sqlite it is one connection, and a transaction on it holds the database's write lock until it
// ends; on postgres it is the pool, and transactions run concurrently (LockTx serialises those that must not).
func (db *DB) Writer() *sql.DB { return db.w }

// Reader is the read-only pool on sqlite. On postgres it is the Writer's pool: a read-only session would be
// session state, which PgBouncer's transaction mode does not keep.
func (db *DB) Reader() *sql.DB { return db.r }

// Dialect is the SQL dialect of the open database, its driver's name: sqlite or postgres.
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
	if db.driver.LockTx == nil {
		return nil
	}
	return db.driver.LockTx(ctx, tx, name)
}

// ForShare ends a SELECT whose rows must not change until its transaction ends: a concurrent UPDATE waits for
// that transaction, or the SELECT waits for it and re-checks its WHERE. Empty on sqlite, whose writes are serial.
func (db *DB) ForShare() string { return db.driver.ForShare }

// IsUniqueViolation reports whether err is a unique or primary-key violation, on any registered driver.
func IsUniqueViolation(err error) bool {
	driversMu.RLock()
	defer driversMu.RUnlock()
	for _, d := range drivers {
		if d.IsUniqueViolation(err) {
			return true
		}
	}
	return false
}

// Check is a /healthz probe that reads through the reader pool.
func (db *DB) Check() health.Check {
	return health.Check{Name: "store", Func: func(ctx context.Context) error {
		var n int
		if err := db.r.QueryRowContext(ctx, db.driver.Check).Scan(&n); err != nil {
			// Not wrapped: a driver error may carry the DSN or the file's path.
			return errors.New("store: read failed")
		}
		return nil
	}}
}
