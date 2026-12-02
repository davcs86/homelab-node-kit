package kit

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

// schema is a database's kit tables: per table, its columns ("name type null|not null") and its keys and
// indexes ("pk(a, b)", "unique(a)", "index(a) partial", "fk(a) users(id) CASCADE"), sorted.
type schema map[string][]string

// typeClass names a column type the same way in both dialects.
var typeClass = map[string]string{
	"TEXT": "text", "INTEGER": "integer", // sqlite
	"text": "text", "bigint": "integer", "integer": "integer", "boolean": "boolean", // postgres
}

// sameAs maps the only PostgreSQL column descriptions allowed to differ to the SQLite ones they stand for:
// SQLite has no boolean, and holds users.disabled as 0 or 1 under a CHECK.
var sameAs = map[string]map[string]string{"users": {"disabled boolean not null": "disabled integer not null"}}

func TestKitMigrationsEquivalentAcrossDialects(t *testing.T) {
	sqliteFiles, err := fs.Glob(files, "sqlite/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	postgresFiles, err := fs.Glob(files, "postgres/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	base := func(paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i] = strings.TrimPrefix(p, p[:strings.Index(p, "/")+1])
		}
		return out
	}
	if !slices.Equal(base(sqliteFiles), base(postgresFiles)) {
		t.Fatalf("kit migrations differ by name: sqlite %v, postgres %v", base(sqliteFiles), base(postgresFiles))
	}

	got := map[string]schema{}
	for _, driver := range []string{"sqlite", "postgres"} {
		db := storetest.Open(t, driver)
		s, err := Stream(db.Dialect())
		if err != nil {
			t.Fatal(err)
		}
		if err := migrate.Run(context.Background(), db, s); err != nil {
			t.Fatalf("%s: %v", driver, err)
		}
		got[driver] = describe(t, db)
	}
	sq, pg := got["sqlite"], got["postgres"]
	if !slices.Equal(slices.Sorted(maps.Keys(sq)), slices.Sorted(maps.Keys(pg))) {
		t.Fatalf("tables differ: sqlite %v, postgres %v", slices.Sorted(maps.Keys(sq)), slices.Sorted(maps.Keys(pg)))
	}
	for table, want := range sq {
		have := slices.Clone(pg[table])
		for i, d := range have {
			if s, ok := sameAs[table][d]; ok {
				have[i] = s
			}
		}
		slices.Sort(have)
		if !slices.Equal(want, have) {
			t.Errorf("%s differs:\nsqlite   %q\npostgres %q", table, want, have)
		}
	}
}

func describe(t *testing.T, db *store.DB) schema {
	t.Helper()
	switch db.Dialect() {
	case "sqlite":
		return describeSQLite(t, db)
	case "postgres":
		return describePostgres(t, db)
	}
	t.Fatalf("no description for dialect %s", db.Dialect())
	return nil
}

func rowsOf(t *testing.T, db *store.DB, q string, args ...any) [][]string {
	t.Helper()
	rows, err := db.Reader().QueryContext(context.Background(), q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out [][]string
	for rows.Next() {
		row := make([]string, len(cols))
		ptrs := make([]any, len(cols))
		for i := range row {
			ptrs[i] = &row[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func column(name, typ string, notNull bool) string {
	class, ok := typeClass[typ]
	if !ok {
		class = "unknown:" + typ
	}
	null := "null"
	if notNull {
		null = "not null"
	}
	return name + " " + class + " " + null
}

func describeSQLite(t *testing.T, db *store.DB) schema {
	s := schema{}
	for _, tr := range rowsOf(t, db, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`) {
		table := tr[0]
		var desc []string
		var pk []string
		// A primary-key column counts as NOT NULL, as on PostgreSQL.
		for _, c := range rowsOf(t, db, `SELECT name, type, "notnull", pk FROM pragma_table_info($1) ORDER BY pk, cid`, table) {
			desc = append(desc, column(c[0], c[1], c[2] == "1" || c[3] != "0"))
			if c[3] != "0" {
				pk = append(pk, c[0])
			}
		}
		if len(pk) > 0 {
			desc = append(desc, "pk("+strings.Join(pk, ", ")+")")
		}
		for _, ix := range rowsOf(t, db, `SELECT name, "unique", origin, partial FROM pragma_index_list($1)`, table) {
			if ix[2] == "pk" {
				continue
			}
			var cols []string
			for _, c := range rowsOf(t, db, `SELECT name FROM pragma_index_info($1) ORDER BY seqno`, ix[0]) {
				cols = append(cols, c[0])
			}
			desc = append(desc, index(ix[1] == "1", cols, ix[3] == "1"))
		}
		fks := map[string][]string{}
		for _, fk := range rowsOf(t, db, `SELECT id, "table", "from", "to", on_delete FROM pragma_foreign_key_list($1) ORDER BY id, seq`, table) {
			fks[fk[0]] = append(fks[fk[0]], fk[1], fk[2], fk[3], fk[4])
		}
		for _, fk := range fks {
			var from, to []string
			for i := 0; i < len(fk); i += 4 {
				from, to = append(from, fk[i+1]), append(to, fk[i+2])
			}
			desc = append(desc, fmt.Sprintf("fk(%s) %s(%s) %s", strings.Join(from, ", "), fk[0], strings.Join(to, ", "), fk[3]))
		}
		slices.Sort(desc)
		s[table] = desc
	}
	return s
}

func index(unique bool, cols []string, partial bool) string {
	kind := "index"
	if unique {
		kind = "unique"
	}
	d := kind + "(" + strings.Join(cols, ", ") + ")"
	if partial {
		d += " partial"
	}
	return d
}

func describePostgres(t *testing.T, db *store.DB) schema {
	s := schema{}
	for _, tr := range rowsOf(t, db, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`) {
		table := tr[0]
		var desc []string
		for _, c := range rowsOf(t, db, `SELECT column_name, data_type, is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1`, table) {
			desc = append(desc, column(c[0], c[1], c[2] == "NO"))
		}
		for _, ix := range rowsOf(t, db, `SELECT ix.indisprimary::text, ix.indisunique::text, (ix.indpred IS NOT NULL)::text,
				array_to_string(ARRAY(SELECT a.attname FROM unnest(ix.indkey::int2[]) WITH ORDINALITY k(n, o)
					JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.n ORDER BY k.o), ',')
			FROM pg_index ix WHERE ix.indrelid = $1::regclass`, table) {
			cols := strings.Split(ix[3], ",")
			if ix[0] == "true" {
				desc = append(desc, "pk("+strings.Join(cols, ", ")+")")
				continue
			}
			desc = append(desc, index(ix[1] == "true", cols, ix[2] == "true"))
		}
		for _, fk := range rowsOf(t, db, `SELECT c.confrelid::regclass::text,
				array_to_string(ARRAY(SELECT a.attname FROM unnest(c.conkey) WITH ORDINALITY k(n, o)
					JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.o), ', '),
				array_to_string(ARRAY(SELECT a.attname FROM unnest(c.confkey) WITH ORDINALITY k(n, o)
					JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n ORDER BY k.o), ', '),
				CASE c.confdeltype WHEN 'c' THEN 'CASCADE' WHEN 'a' THEN 'NO ACTION' ELSE c.confdeltype::text END
			FROM pg_constraint c WHERE c.contype = 'f' AND c.conrelid = $1::regclass`, table) {
			desc = append(desc, fmt.Sprintf("fk(%s) %s(%s) %s", fk[1], fk[0], fk[2], fk[3]))
		}
		slices.Sort(desc)
		s[table] = desc
	}
	return s
}
