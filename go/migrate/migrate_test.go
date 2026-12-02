package migrate_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), store.Config{Driver: "sqlite", DataDir: t.TempDir(), Name: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func files(kv ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return m
}

func sqlite(name string, fsys fstest.MapFS) migrate.Stream {
	return migrate.Stream{Name: name, FS: fsys, Dialect: "sqlite"}
}

func query(t *testing.T, db *store.DB, q string) string {
	t.Helper()
	var s string
	if err := db.Reader().QueryRowContext(context.Background(), q).Scan(&s); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return s
}

func run(t *testing.T, db *store.DB, streams ...migrate.Stream) {
	t.Helper()
	if err := migrate.Run(context.Background(), db, streams...); err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, db *store.DB, want []string, streams ...migrate.Stream) {
	t.Helper()
	err := migrate.Run(context.Background(), db, streams...)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not contain %q", err, w)
		}
	}
}

func tableExists(t *testing.T, db *store.DB, name string) bool {
	return query(t, db, "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = '"+name+"'") == "1"
}

func TestAppliesInOrderPerStream(t *testing.T) {
	db := openDB(t)
	v := files(
		"0002_seed.sql", "INSERT INTO t (a) VALUES (1);",
		"0001_create.sql", "CREATE TABLE t (a INTEGER NOT NULL) STRICT;",
		"0003_more.sql", "INSERT INTO t (a) SELECT max(a) + 1 FROM t; INSERT INTO t (a) VALUES (10);",
		"README.md", "not a migration",
	)
	run(t, db, sqlite("tenant", v))
	run(t, db, sqlite("tenant", v)) // an applied file is never rerun
	if got := query(t, db, "SELECT group_concat(a, ',') FROM (SELECT a FROM t ORDER BY a)"); got != "1,2,10" {
		t.Fatalf("rows %s", got)
	}
	v["0004_last.sql"] = &fstest.MapFile{Data: []byte("INSERT INTO t (a) VALUES (20);")}
	run(t, db, sqlite("tenant", v))
	if got := query(t, db, "SELECT count(*) FROM t"); got != "4" {
		t.Fatalf("rows %s after 0004", got)
	}
}

func TestRefusesGap(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;", "0003_c.sql", "CREATE TABLE c (x INTEGER) STRICT;")
	refused(t, db, []string{"tenant", "0002"}, sqlite("tenant", v))
	refused(t, db, []string{"tenant", "0001"}, sqlite("tenant", files("0002_b.sql", "SELECT 1;")))
	if tableExists(t, db, "a") {
		t.Fatal("a stream with a gap was partly applied")
	}
}

func TestRefusesDuplicate(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;", "0001_b.sql", "CREATE TABLE b (x INTEGER) STRICT;")
	refused(t, db, []string{"tenant", "0001"}, sqlite("tenant", v))
	refused(t, db, []string{"kit"}, sqlite("kit", files()), sqlite("kit", files()))
}

func TestRefusesBadFileName(t *testing.T) {
	db := openDB(t)
	refused(t, db, []string{"tenant", "1_a.sql"}, sqlite("tenant", files("1_a.sql", "SELECT 1;")))
}

func TestRefusesNewerStoredVersion(t *testing.T) {
	db := openDB(t)
	run(t, db, sqlite("tenant", files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;", "0002_b.sql", "CREATE TABLE b (x INTEGER) STRICT;")))
	refused(t, db, []string{`"tenant"`, "version 2,", "binary's 1"}, sqlite("tenant", files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;")))
}

func TestTwoStreamsAreIndependent(t *testing.T) {
	db := openDB(t)
	kit := files("0001_users.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY) STRICT;", "0002_sessions.sql", "CREATE TABLE sessions (id INTEGER PRIMARY KEY) STRICT;")
	tenant := files("0001_items.sql", "CREATE TABLE items (id INTEGER PRIMARY KEY) STRICT;")
	run(t, db, sqlite("kit", kit), sqlite("tenant", tenant))
	tenant["0002_tags.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE tags (id INTEGER PRIMARY KEY) STRICT;")}
	run(t, db, sqlite("kit", kit), sqlite("tenant", tenant))
	for _, table := range []string{"users", "sessions", "items", "tags"} {
		if !tableExists(t, db, table) {
			t.Fatalf("table %s missing", table)
		}
	}
	// A stream run alone leaves the other's version alone.
	run(t, db, sqlite("tenant", tenant))
	refused(t, db, []string{"kit"}, sqlite("kit", files("0001_users.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY) STRICT;")))
}

func TestFailedFileLeavesVersionUnchanged(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;", "0002_bad.sql", "CREATE TABLE b (x INTEGER) STRICT; INSERT INTO nope VALUES (1);")
	refused(t, db, []string{"tenant", "0002_bad.sql"}, sqlite("tenant", v))
	if tableExists(t, db, "b") {
		t.Fatal("the failed file's first statement was kept")
	}
	v["0002_bad.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE b (x INTEGER) STRICT;")}
	run(t, db, sqlite("tenant", v))
	if !tableExists(t, db, "b") {
		t.Fatal("0002 not applied after the fix")
	}
}

func TestRefusesDialectMismatch(t *testing.T) {
	db := openDB(t)
	refused(t, db, []string{"tenant", `"postgres"`}, migrate.Stream{Name: "tenant", FS: files(), Dialect: "postgres"})
}

func TestNilFSIsRefusedNamingTheStream(t *testing.T) {
	db := openDB(t)
	refused(t, db, []string{"tenant", "no FS"}, migrate.Stream{Name: "tenant", Dialect: "sqlite"})
}

func TestUpToDateStreamTakesNoWriteLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "svc.db")
	db, err := store.Open(context.Background(), store.Config{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER) STRICT;", "0002_b.sql", "CREATE TABLE b (x INTEGER) STRICT;")
	run(t, db, sqlite("tenant", v))

	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	conn, err := other.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := migrate.Run(ctx, db, sqlite("tenant", v)); err != nil {
		t.Fatalf("Run on an up-to-date database waited on the write lock: %v", err)
	}
}
