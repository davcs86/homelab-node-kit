package migrate_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

// openDB opens a new database of the pass's driver; the test migrations below are valid in both dialects.
func openDB(t *testing.T) *store.DB {
	t.Helper()
	return storetest.Open(t, kittest.Driver())
}

func files(kv ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return m
}

func stream(name string, fsys fstest.MapFS) migrate.Stream {
	return migrate.Stream{Name: name, FS: fsys, Dialect: kittest.Driver()}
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
	q := map[string]string{
		"sqlite":   "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = $1",
		"postgres": "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1",
	}[db.Dialect()]
	var n int
	if err := db.Reader().QueryRowContext(context.Background(), q, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestAppliesInOrderPerStream(t *testing.T) {
	db := openDB(t)
	v := files(
		"0002_seed.sql", "INSERT INTO t (a) VALUES (1);",
		"0001_create.sql", "CREATE TABLE t (a INTEGER NOT NULL);",
		"0003_more.sql", "INSERT INTO t (a) SELECT max(a) + 1 FROM t; INSERT INTO t (a) VALUES (10);",
		"README.md", "not a migration",
	)
	run(t, db, stream("tenant", v))
	run(t, db, stream("tenant", v)) // an applied file is never rerun
	// 105 is 1, 2 and 10 squared and summed.
	if got := query(t, db, "SELECT CAST(sum(a * a) AS TEXT) FROM t"); got != "105" {
		t.Fatalf("rows %s", got)
	}
	v["0004_last.sql"] = &fstest.MapFile{Data: []byte("INSERT INTO t (a) VALUES (20);")}
	run(t, db, stream("tenant", v))
	if got := query(t, db, "SELECT count(*) FROM t"); got != "4" {
		t.Fatalf("rows %s after 0004", got)
	}
}

func TestRefusesGap(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER);", "0003_c.sql", "CREATE TABLE c (x INTEGER);")
	refused(t, db, []string{"tenant", "0002"}, stream("tenant", v))
	refused(t, db, []string{"tenant", "0001"}, stream("tenant", files("0002_b.sql", "SELECT 1;")))
	if tableExists(t, db, "a") {
		t.Fatal("a stream with a gap was partly applied")
	}
}

func TestRefusesDuplicate(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER);", "0001_b.sql", "CREATE TABLE b (x INTEGER);")
	refused(t, db, []string{"tenant", "0001"}, stream("tenant", v))
	refused(t, db, []string{"kit"}, stream("kit", files()), stream("kit", files()))
}

func TestRefusesBadFileName(t *testing.T) {
	db := openDB(t)
	refused(t, db, []string{"tenant", "1_a.sql"}, stream("tenant", files("1_a.sql", "SELECT 1;")))
}

func TestRefusesNewerStoredVersion(t *testing.T) {
	db := openDB(t)
	run(t, db, stream("tenant", files("0001_a.sql", "CREATE TABLE a (x INTEGER);", "0002_b.sql", "CREATE TABLE b (x INTEGER);")))
	refused(t, db, []string{`"tenant"`, "version 2,", "binary's 1"}, stream("tenant", files("0001_a.sql", "CREATE TABLE a (x INTEGER);")))
}

func TestTwoStreamsAreIndependent(t *testing.T) {
	db := openDB(t)
	kit := files("0001_users.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY);", "0002_sessions.sql", "CREATE TABLE sessions (id INTEGER PRIMARY KEY);")
	tenant := files("0001_items.sql", "CREATE TABLE items (id INTEGER PRIMARY KEY);")
	run(t, db, stream("kit", kit), stream("tenant", tenant))
	tenant["0002_tags.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE tags (id INTEGER PRIMARY KEY);")}
	run(t, db, stream("kit", kit), stream("tenant", tenant))
	for _, table := range []string{"users", "sessions", "items", "tags"} {
		if !tableExists(t, db, table) {
			t.Fatalf("table %s missing", table)
		}
	}
	// A stream run alone leaves the other's version alone.
	run(t, db, stream("tenant", tenant))
	refused(t, db, []string{"kit"}, stream("kit", files("0001_users.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY);")))
}

func TestFailedFileLeavesVersionUnchanged(t *testing.T) {
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER);", "0002_bad.sql", "CREATE TABLE b (x INTEGER); INSERT INTO nope VALUES (1);")
	refused(t, db, []string{"tenant", "0002_bad.sql"}, stream("tenant", v))
	if tableExists(t, db, "b") {
		t.Fatal("the failed file's first statement was kept")
	}
	v["0002_bad.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE b (x INTEGER);")}
	run(t, db, stream("tenant", v))
	if !tableExists(t, db, "b") {
		t.Fatal("0002 not applied after the fix")
	}
}

func TestRefusesDialectMismatch(t *testing.T) {
	db := openDB(t)
	other := map[string]string{"sqlite": "postgres", "postgres": "sqlite"}[db.Dialect()]
	refused(t, db, []string{"tenant", `"` + other + `"`}, migrate.Stream{Name: "tenant", FS: files(), Dialect: other})
}

func TestNilFSIsRefusedNamingTheStream(t *testing.T) {
	db := openDB(t)
	refused(t, db, []string{"tenant", "no FS"}, migrate.Stream{Name: "tenant", Dialect: db.Dialect()})
}

func TestUpToDateStreamTakesNoWriteLock(t *testing.T) {
	if kittest.Driver() != "sqlite" {
		t.Skip("SQLite's write lock; TestUpToDateStreamTakesNoMigrationLock is PostgreSQL's")
	}
	path := filepath.Join(t.TempDir(), "svc.db")
	db, err := store.Open(context.Background(), store.Config{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER);", "0002_b.sql", "CREATE TABLE b (x INTEGER);")
	run(t, db, stream("tenant", v))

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
	if err := migrate.Run(ctx, db, stream("tenant", v)); err != nil {
		t.Fatalf("Run on an up-to-date database waited on the write lock: %v", err)
	}
}

func TestUpToDateStreamTakesNoMigrationLock(t *testing.T) {
	if kittest.Driver() != "postgres" {
		t.Skip("PostgreSQL's migration lock; TestUpToDateStreamTakesNoWriteLock is SQLite's")
	}
	db := openDB(t)
	v := files("0001_a.sql", "CREATE TABLE a (x INTEGER);")
	run(t, db, stream("tenant", v))

	ctx := context.Background()
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if err := db.LockTx(ctx, tx, "nodekit.migrate"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := migrate.Run(ctx, db, stream("tenant", v)); err != nil {
		t.Fatalf("Run on an up-to-date database waited on the migration lock: %v", err)
	}
}

func TestConcurrentRunsApplyEachFileOnce(t *testing.T) {
	db := openDB(t)
	v := files(
		"0001_create.sql", "CREATE TABLE t (a INTEGER NOT NULL);",
		"0002_seed.sql", "INSERT INTO t (a) VALUES (1);",
		"0003_more.sql", "CREATE TABLE u (a INTEGER NOT NULL); INSERT INTO t (a) VALUES (2);",
	)
	const migrators = 6
	errs := make([]error, migrators)
	var wg sync.WaitGroup
	for i := range migrators {
		wg.Go(func() { errs[i] = migrate.Run(context.Background(), db, stream("tenant", v)) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("migrator %d: %v", i, err)
		}
	}
	if got := query(t, db, "SELECT CAST(count(*) AS TEXT) FROM t"); got != "2" {
		t.Fatalf("rows %s, want 2: a file ran more than once", got)
	}
}
