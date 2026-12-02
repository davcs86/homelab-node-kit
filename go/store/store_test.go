package store_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/store"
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
	db := open(t, store.Config{Driver: "sqlite", DataDir: t.TempDir(), Name: "svc"})
	ctx := context.Background()
	if _, err := db.Writer().ExecContext(ctx, "CREATE TABLE t (g INTEGER NOT NULL, i INTEGER NOT NULL, PRIMARY KEY (g, i)) STRICT"); err != nil {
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
				if _, err := tx.ExecContext(ctx, "INSERT INTO t (g, i) VALUES (?, ?)", g, i); err != nil {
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
	var integrity string
	if err := db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err := db.Writer().QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatal(err)
	}
	if n != writers*each || integrity != "ok" {
		t.Fatalf("rows %d, want %d; integrity %q", n, writers*each, integrity)
	}
}
