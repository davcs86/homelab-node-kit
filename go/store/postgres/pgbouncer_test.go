package postgres_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/store"
)

// EnvPgBouncer names a JSON file {"admin": URL, "pooled": URL} for PgBouncer in front of the TLS server: its admin
// console, and a database through it. EnvPgBouncerXacts, when set, is the least it must have served so far.
const (
	EnvPgBouncer      = "NODEKIT_TEST_PGBOUNCER"
	EnvPgBouncerXacts = "NODEKIT_TEST_PGBOUNCER_XACTS"
)

// wantPgBouncer is the platform's PgBouncer settings (roles/db_host; default_pool_size is db_pgbouncer_pool_size).
var wantPgBouncer = map[string]string{
	"pool_mode": "transaction", "max_prepared_statements": "100", "client_tls_sslmode": "require",
	"auth_type": "scram-sha-256", "default_pool_size": "20",
}

// TestPgBouncerIsInThePath proves the pooled URL reaches PgBouncer 1.26 in transaction mode: its console's
// transaction count grows by what the store sends through it.
func TestPgBouncerIsInThePath(t *testing.T) {
	path := os.Getenv(EnvPgBouncer)
	switch {
	case path == "" && os.Getenv("CI") != "":
		t.Fatal(EnvPgBouncer + " is unset under CI, where PgBouncer must be proven in the path")
	case path == "":
		t.Skip(EnvPgBouncer + " is unset: the PgBouncer test skipped")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var urls struct{ Admin, Pooled string }
	if err := json.Unmarshal(b, &urls); err != nil {
		t.Fatal(err)
	}
	console, err := sql.Open("pgx", urls.Admin+"&default_query_exec_mode=simple_protocol")
	if err != nil {
		t.Fatal(err)
	}
	defer console.Close()
	ctx := context.Background()

	var version string
	if err := console.QueryRowContext(ctx, "SHOW VERSION").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(version, "PgBouncer 1.26.") {
		t.Fatalf("SHOW VERSION = %q, want PgBouncer 1.26.x", version)
	}
	config := show(t, console, "SHOW CONFIG")
	for key, want := range wantPgBouncer {
		if config[key] != want {
			t.Errorf("PgBouncer %s = %q, want %q", key, config[key], want)
		}
	}
	xacts := func() int {
		n, err := strconv.Atoi(show(t, console, "SHOW TOTALS")["total_xact_count"])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	before := xacts()
	if least, _ := strconv.Atoi(os.Getenv(EnvPgBouncerXacts)); before < least {
		t.Fatalf("PgBouncer has served %d transactions, want at least %d", before, least)
	}
	db, err := store.Open(ctx, store.Config{Driver: "postgres", DSN: urls.Pooled})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const sent = 5
	for range sent {
		tx, err := db.Writer().BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "SELECT $1::int", 1); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if after := xacts(); after-before < sent {
		t.Fatalf("PgBouncer counted %d transactions for the %d sent: it is not in the path", after-before, sent)
	}
	t.Logf("%s, %d transactions before, pool_mode=%s, max_prepared_statements=%s", version, before,
		config["pool_mode"], config["max_prepared_statements"])
}

// show reads a two-or-more-column console result as its first two columns.
func show(t *testing.T, console *sql.DB, cmd string) map[string]string {
	t.Helper()
	rows, err := console.QueryContext(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := map[string]string{}
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out[vals[0].String] = vals[1].String
	}
	return out
}
