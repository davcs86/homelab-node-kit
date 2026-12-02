// Package postgres opens a PostgreSQL database as one small pool that works through PgBouncer in transaction mode.
package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Open parses dsn, opens a pool of at most maxConns connections and pings it. No error holds dsn or the
// driver's text, which can quote it.
func Open(ctx context.Context, dsn string, maxConns int) (*sql.DB, error) {
	if maxConns < 1 {
		return nil, errors.New("postgres: the pool needs at least one connection")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("postgres: the connection string does not parse")
	}
	// Exec sends each statement as one unnamed parse-bind-execute: nothing outlives a transaction.
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := sql.OpenDB(connector{stdlib.GetConnector(*cfg)})
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// connector replaces a failed connection's error, which names the server, role and database.
type connector struct{ driver.Connector }

func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err == nil {
		return conn, nil
	}
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		return nil, fmt.Errorf("postgres: connect: the server refused (SQLSTATE %s)", pgErr.Code)
	case ctx.Err() != nil:
		return nil, fmt.Errorf("postgres: connect: %w", ctx.Err())
	}
	return nil, errors.New("postgres: connect: the server is unreachable or refused TLS")
}

// IsUniqueViolation reports whether err is a unique or primary-key violation.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// LockTx takes the advisory lock named name in tx; PostgreSQL releases it when tx ends.
func LockTx(ctx context.Context, tx *sql.Tx, name string) error {
	h := fnv.New64a()
	h.Write([]byte(name))
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(h.Sum64())); err != nil {
		return fmt.Errorf("postgres: lock %s: %w", name, err)
	}
	return nil
}
