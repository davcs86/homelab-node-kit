package store_test

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

func open(t *testing.T, cfg store.Config) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestOpenCreatesPrivateFileInDataDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	open(t, store.Config{Driver: "sqlite", DataDir: dir, Name: "svc"})
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "svc.db"): 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Fatalf("%s mode %o, want %o", path, got, want)
		}
	}
}

func TestSQLiteSettings(t *testing.T) {
	db := open(t, store.Config{Driver: "sqlite", DataDir: t.TempDir(), Name: "svc"})
	ctx := context.Background()
	for pragma, want := range map[string]string{"journal_mode": "wal", "foreign_keys": "1", "auto_vacuum": "2", "busy_timeout": "5000", "temp_store": "2"} {
		var got string
		if err := db.Writer().QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("writer %s = %s, want %s", pragma, got, want)
		}
	}
	if n := db.Writer().Stats().MaxOpenConnections; n != 1 {
		t.Fatalf("writer max open connections %d, want 1", n)
	}
	if _, err := db.Reader().ExecContext(ctx, "CREATE TABLE t (a INTEGER)"); err == nil {
		t.Fatal("reader accepted a write")
	}
	if db.Dialect() != "sqlite" {
		t.Fatalf("dialect %q", db.Dialect())
	}
}

func TestDSNIsTheFilePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "other.db")
	open(t, store.Config{Driver: "sqlite", DSN: path})
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownDriverIsNamed(t *testing.T) {
	_, err := store.Open(context.Background(), store.Config{Driver: "oracle", DataDir: t.TempDir(), Name: "svc"})
	if err == nil || !strings.Contains(err.Error(), "oracle") {
		t.Fatalf("error %v does not name the driver", err)
	}
}

func TestCheckFailsWithoutThePath(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(context.Background(), store.Config{Driver: "sqlite", DataDir: dir, Name: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	check := db.Check()
	if err := check.Func(context.Background()); err != nil {
		t.Fatalf("healthy check failed: %v", err)
	}
	_ = db.Close()
	err = check.Func(context.Background())
	if err == nil || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "svc.db") {
		t.Fatalf("closed store check error %v", err)
	}
}

func TestConcurrentWritersDoNotCorrupt(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) { concurrentWriters(t, storetest.Open(t, driver)) })
	}
}

func concurrentWriters(t *testing.T, db *store.DB) {
	ctx := context.Background()
	table := map[string]string{
		"sqlite":   "CREATE TABLE t (g INTEGER NOT NULL, i INTEGER NOT NULL, PRIMARY KEY (g, i)) STRICT",
		"postgres": "CREATE TABLE t (g INTEGER NOT NULL, i INTEGER NOT NULL, PRIMARY KEY (g, i))",
	}[db.Dialect()]
	if _, err := db.Writer().ExecContext(ctx, table); err != nil {
		t.Fatal(err)
	}
	const writers, each = 8, 50
	var wg sync.WaitGroup
	errs := make(chan error, writers*2)
	for g := range writers {
		wg.Go(func() {
			for i := range each {
				tx, err := db.Writer().BeginTx(ctx, nil)
				if err != nil {
					errs <- err
					return
				}
				if _, err := tx.ExecContext(ctx, "INSERT INTO t (g, i) VALUES ($1, $2)", g, i); err != nil {
					_ = tx.Rollback()
					errs <- err
					return
				}
				if err := tx.Commit(); err != nil {
					errs <- err
					return
				}
			}
		})
		wg.Go(func() {
			for range each {
				var n int
				if err := db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != writers*each {
		t.Fatalf("rows %d, want %d", n, writers*each)
	}
	if db.Dialect() != "sqlite" {
		return
	}
	var integrity string
	if err := db.Writer().QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity %q, %v", integrity, err)
	}
}

// TestPostgresPoolIsSmallAndCapped counts the server's connections to the database while more callers than
// the pool's maximum query at once.
func TestPostgresPoolIsSmallAndCapped(t *testing.T) {
	for maxConns, want := range map[int]int{0: store.DefaultMaxConns, 2: 2} {
		cfg := storetest.Config(t, "postgres")
		cfg.MaxConns = maxConns
		db := open(t, cfg)
		if db.Reader() != db.Writer() || db.Dialect() != "postgres" {
			t.Errorf("reader and writer are not one postgres pool")
		}
		watcher, err := sql.Open("pgx", cfg.DSN+"&default_query_exec_mode=exec")
		if err != nil {
			t.Fatal(err)
		}
		defer watcher.Close()
		ctx := context.Background()
		var wg sync.WaitGroup
		for range 3 * want {
			wg.Go(func() {
				if _, err := db.Reader().ExecContext(ctx, "SELECT pg_sleep(0.3)"); err != nil {
					t.Error(err)
				}
			})
		}
		peak := 0
		for range 10 {
			var n int
			if err := watcher.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND pid <> pg_backend_pid()`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			peak = max(peak, n)
			time.Sleep(50 * time.Millisecond)
		}
		wg.Wait()
		if peak == 0 || peak > want {
			t.Errorf("MaxConns %d: %d server connections at peak, want 1 to %d", maxConns, peak, want)
		}
	}
}

// TestPostgresLeavesNoPreparedStatement: statements are unnamed, so none outlives its transaction
// (PgBouncer's transaction mode hands the next one to another client).
func TestPostgresLeavesNoPreparedStatement(t *testing.T) {
	db := storetest.Open(t, "postgres")
	ctx := context.Background()
	conn, err := db.Writer().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, arg := range []string{"a", "b", "c"} {
		var s string
		if err := conn.QueryRowContext(ctx, `SELECT $1::text || $2::text`, "x", arg).Scan(&s); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM pg_prepared_statements`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d prepared statements stay on the connection, err %v", n, err)
	}
}

func TestPostgresErrorsNeverHoldTheConnectionString(t *testing.T) {
	server := storetest.Config(t, "postgres").DSN
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	wrongDB := *u
	wrongDB.Path = "/nodekit_no_such_database_7f3a"
	unreachable := "postgres://someone:hunter2-secret@127.0.0.1:1/nodekit_db_9c1e?sslmode=disable&connect_timeout=2"
	for name, dsn := range map[string]string{
		"unparsable":  "postgres://someone:hunter2-secret@[::1/nodekit_db_9c1e",
		"unreachable": unreachable,
		"refused":     wrongDB.String(),
	} {
		_, err := store.Open(context.Background(), store.Config{Driver: "postgres", DSN: dsn})
		if err == nil {
			t.Fatalf("%s: opened", name)
		}
		for _, part := range []string{"hunter2-secret", "someone", "nodekit_db_9c1e", "nodekit_no_such_database_7f3a", "127.0.0.1", u.Host} {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%s: error %q holds %q", name, err, part)
			}
		}
	}
	_, err = store.Open(context.Background(), store.Config{Driver: "postgres", DSN: wrongDB.String()})
	if !strings.Contains(err.Error(), "SQLSTATE 3D000") {
		t.Errorf("a refusal %q does not name its SQLSTATE", err)
	}
}

// TestCIServerCollationIsTurkish: CI's server (POSTGRES_INITDB_ARGS) folds case as tr-TR, where lower('I') is
// a dotless i, so the PostgreSQL suites there prove they rely on no collation.
func TestCIServerCollationIsTurkish(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("CI's server only")
	}
	var lower string
	if err := storetest.Open(t, "postgres").Reader().QueryRowContext(context.Background(), "SELECT lower('I')").Scan(&lower); err != nil {
		t.Fatal(err)
	}
	if lower != "ı" {
		t.Fatalf("lower('I') = %q: the server's collation is not tr-TR", lower)
	}
}
