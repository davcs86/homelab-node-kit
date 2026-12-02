// Package postgres registers store's postgres driver: one small pool that works through PgBouncer in
// transaction mode. A service on PostgreSQL imports it for that effect.
package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/davcs86/homelab-node-kit/go/store"
)

// Pool timings. A connection is replaced after maxLifetime and closed after maxIdle unused; a caller whose context
// has no deadline waits at most acquireTimeout for a connection.
const (
	maxLifetime = 30 * time.Minute
	maxIdle     = 5 * time.Minute
)

var acquireTimeout = 30 * time.Second

func init() {
	store.Register("postgres", store.Driver{
		Open:              open,
		LockTx:            lockTx,
		ForShare:          " FOR SHARE",
		IsUniqueViolation: isUniqueViolation,
		Check:             "SELECT 1",
	})
}

// open parses cfg.DSN, opens one pool of at most cfg.MaxConns connections, serving as writer and reader, and
// pings it. No error holds the DSN or the driver's text, which can quote it.
func open(ctx context.Context, cfg store.Config) (*sql.DB, *sql.DB, error) {
	maxConns := cfg.MaxConns
	switch {
	case maxConns < 0 || maxConns > store.MaxConnsLimit:
		return nil, nil, store.ErrMaxConns
	case maxConns == 0:
		maxConns = store.DefaultMaxConns
	}
	db, err := connect(ctx, cfg.DSN, maxConns)
	return db, db, err
}

func connect(ctx context.Context, dsn string, maxConns int) (*sql.DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	// Matched on pgconn's own words: its errors quote the file's path, which must not reach ours.
	switch {
	case err != nil && strings.Contains(err.Error(), "unable to read CA file"):
		return nil, fmt.Errorf("%w: the CA file named by sslrootcert cannot be read", store.ErrConnectionString)
	case err != nil && strings.Contains(err.Error(), "unable to add CA to cert pool"):
		return nil, fmt.Errorf("%w: the CA file named by sslrootcert holds no PEM certificate", store.ErrConnectionString)
	case dsn == "" || err != nil:
		return nil, fmt.Errorf("%w: it is empty or does not parse", store.ErrConnectionString)
	}
	if err := requireVerifiedTLS(cfg.ConnConfig.Config); err != nil {
		return nil, err
	}
	// Exec sends each statement as one unnamed parse-bind-execute: nothing outlives a transaction.
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.MaxConns, cfg.MinConns = int32(maxConns), 0
	cfg.MaxConnLifetime, cfg.MaxConnIdleTime = maxLifetime, maxIdle
	pool, err := pgxpool.NewWithConfig(context.WithoutCancel(ctx), cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: it does not configure a pool", store.ErrConnectionString)
	}
	// database/sql keeps no idle connections: they wait in the pool, which hands each to the next caller.
	db := sql.OpenDB(connector{Connector: stdlib.GetPoolConnector(pool), pool: pool, maxConns: maxConns})
	db.SetMaxIdleConns(0)
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// requireVerifiedTLS refuses a configuration under which any attempt (cfg, then each fallback) would not
// authenticate the server, unless every host is a loopback address or a Unix socket.
func requireVerifiedTLS(cfg pgconn.Config) error {
	worst, local := check(cfg.TLSConfig), loopback(cfg.Host)
	for _, f := range cfg.Fallbacks {
		worst = max(worst, check(f.TLSConfig))
		local = local && loopback(f.Host)
	}
	switch {
	case local || worst == verified:
		return nil
	case worst == unverified:
		return fmt.Errorf("%w: for a host that is not a loopback address or a Unix socket, sslmode must be"+
			" verify-full or verify-ca, which verify the server's certificate", store.ErrConnectionString)
	}
	return fmt.Errorf("%w: for a host that is not a loopback address or a Unix socket, sslmode=verify-ca needs the"+
		" CA file named by sslrootcert: use verify-full or verify-ca with that file", store.ErrConnectionString)
}

type verification int

const (
	verified verification = iota
	// chainOnly checks the chain against the system's roots and no name: any public certificate passes.
	chainOnly
	unverified
)

// check classifies pgx's TLS config. verify-full keeps Go's chain and name check. verify-ca (and require
// with a root file) skips it for VerifyPeerCertificate, which checks the chain against RootCAs only.
func check(c *tls.Config) verification {
	switch {
	case c == nil, c.InsecureSkipVerify && c.VerifyPeerCertificate == nil:
		return unverified
	case c.InsecureSkipVerify && c.RootCAs == nil:
		return chainOnly
	}
	return verified
}

// loopback is true for a loopback IP address or a Unix socket directory; a name, even localhost, is not.
func loopback(host string) bool {
	if strings.HasPrefix(host, "/") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// connector bounds the wait for a pooled connection, replaces connection errors with their class, which never
// names the server, role or database, and closes the pool with the sql.DB.
type connector struct {
	driver.Connector
	pool     *pgxpool.Pool
	maxConns int
}

func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	acquire := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		acquire, cancel = context.WithTimeout(ctx, acquireTimeout)
		defer cancel()
	}
	conn, err := c.Connector.Connect(acquire)
	switch {
	case err == nil:
		return conn, nil
	case ctx.Err() != nil:
		return nil, fmt.Errorf("postgres: connect: %w", ctx.Err())
	case acquire.Err() != nil:
		return nil, fmt.Errorf("postgres: all %d connections stayed busy, or none opened, for %v", c.maxConns, acquireTimeout)
	}
	return nil, fmt.Errorf("postgres: connect: %s", class(err))
}

// Close does not wait for connections still in use: pgxpool's Close would, and a leaked one would hang shutdown.
func (c connector) Close() error {
	go c.pool.Close()
	return nil
}

// class names what kind of failure err is, in words that hold none of its text.
func class(err error) string {
	var (
		pgErr     *pgconn.PgError
		dnsErr    *net.DNSError
		unknownCA x509.UnknownAuthorityError
		hostname  x509.HostnameError
		invalid   x509.CertificateInvalidError
		verify    *tls.CertificateVerificationError
		record    tls.RecordHeaderError
		alert     tls.AlertError
		opErr     *net.OpError
	)
	switch {
	case errors.As(err, &pgErr) && (pgErr.Code == "28P01" || pgErr.Code == "28000"):
		return "authentication failed (SQLSTATE " + pgErr.Code + ")"
	case errors.As(err, &pgErr):
		return "the server refused (SQLSTATE " + pgErr.Code + ")"
	case errors.As(err, &dnsErr):
		return "the server's name does not resolve"
	case errors.As(err, &unknownCA), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verify):
		return "TLS: the server's certificate did not verify"
	case errors.As(err, &record), errors.As(err, &alert), strings.Contains(err.Error(), "server refused TLS connection"):
		return "TLS: the server refused or broke the handshake"
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.As(err, &opErr):
		return "the server is unreachable or refused the connection"
	}
	return "the connection failed"
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// lockTx takes the advisory lock named name in tx; PostgreSQL releases it when tx ends.
func lockTx(ctx context.Context, tx *sql.Tx, name string) error {
	h := fnv.New64a()
	h.Write([]byte(name))
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(h.Sum64())); err != nil {
		return fmt.Errorf("postgres: lock %s: %w", name, err)
	}
	return nil
}
