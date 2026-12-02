// Package storetest gives each test a new, empty database of either driver, removed when the test ends.
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"github.com/davcs86/homelab-node-kit/go/store"
	_ "github.com/davcs86/homelab-node-kit/go/store/postgres" // registers store's postgres driver
)

// EnvPostgres names the server PostgreSQL tests run on: a connection string whose role may create databases.
const EnvPostgres = "NODEKIT_TEST_POSTGRES"

// PostgresServer returns EnvPostgres's value; when it is unset, missing says so. PostgreSQL tests then skip,
// except under CI (CI set to anything), where they fail: required is true.
func PostgresServer() (server, missing string, required bool) {
	server, required = os.Getenv(EnvPostgres), os.Getenv("CI") != ""
	switch {
	case server != "":
		return server, "", required
	case required:
		return "", EnvPostgres + " is unset under CI, where PostgreSQL tests must run", required
	default:
		return "", EnvPostgres + " is unset: PostgreSQL tests skipped", required
	}
}

// Config returns the configuration of a new, empty database of driver (sqlite or postgres), removed when t ends.
func Config(t testing.TB, driver string) store.Config {
	t.Helper()
	switch driver {
	case "sqlite":
		return store.Config{Driver: "sqlite", DataDir: t.TempDir(), Name: "test"}
	case "postgres":
		return store.Config{Driver: "postgres", DSN: postgresDatabase(t)}
	}
	t.Fatalf("storetest: unknown driver %q", driver)
	return store.Config{}
}

// Open opens Config(t, driver) and closes it when t ends.
func Open(t testing.TB, driver string) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), Config(t, driver))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// postgresDatabase creates a database on the server EnvPostgres names and returns its connection string.
func postgresDatabase(t testing.TB) string {
	t.Helper()
	server, missing, required := PostgresServer()
	switch {
	case missing != "" && required:
		t.Fatal(missing)
	case missing != "":
		t.Skip(missing)
	}
	u, err := url.Parse(server)
	if err != nil {
		t.Fatalf("storetest: %s is not a URL", EnvPostgres)
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	name := "nodekit_test_" + hex.EncodeToString(b[:])
	admin := func(stmt string) {
		t.Helper()
		db, err := sql.Open("pgx", server)
		if err != nil {
			t.Fatalf("storetest: %v", err)
		}
		defer db.Close()
		if _, err := db.ExecContext(context.Background(), stmt); err != nil {
			t.Fatalf("storetest: %s: %v", stmt, err)
		}
	}
	admin(`CREATE DATABASE "` + name + `"`)
	t.Cleanup(func() { admin(`DROP DATABASE "` + name + `" WITH (FORCE)`) })
	u.Path = "/" + name
	return u.String()
}
