package kit

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

// schema is a database's kit tables: per table, its columns ("name type null|not null[ default v]"), keys and
// indexes ("pk(a, b)", "unique(a)", "index(a) where p", "fk(a) users(id) CASCADE") and CHECKs ("check e"), sorted.
type schema map[string][]string

// typeClass names a column type the same way in both dialects.
var typeClass = map[string]string{
	"TEXT": "text", "INTEGER": "integer", // sqlite
	"text": "text", "bigint": "integer", "integer": "integer", "boolean": "boolean", // postgres
}

// sameAs maps the only PostgreSQL column descriptions allowed to differ to the SQLite ones they stand for:
// SQLite has no boolean, and holds users.disabled as 0 or 1 under a CHECK.
var sameAs = map[string]map[string]string{"users": {"disabled boolean not null default false": "disabled integer not null default 0"}}

// dialectOnly are the descriptions only one dialect has, each standing for the other's mechanism: SQLite's
// 0-or-1 CHECK for PostgreSQL's boolean, and PostgreSQL's lowercase CHECK, with bytewise UNIQUE, for SQLite's
// NOCASE (asserted by TestUsernameRulePerDialect).
var dialectOnly = map[string]map[string][]string{
	"sqlite":   {"users": {"check disabled IN (0, 1)"}},
	"postgres": {"users": {"check username = lower(username)"}},
}

// without asserts that s[table] holds each of only and returns it without them.
func without(t *testing.T, dialect, table string, s, only []string) []string {
	t.Helper()
	out := slices.Clone(s)
	for _, d := range only {
		i := slices.Index(out, d)
		if i < 0 {
			t.Errorf("%s %s lacks %q", dialect, table, d)
			continue
		}
		out = slices.Delete(out, i, i+1)
	}
	return out
}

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
		want = without(t, "sqlite", table, want, dialectOnly["sqlite"][table])
		have := without(t, "postgres", table, pg[table], dialectOnly["postgres"][table])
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

// checks returns the expression of each CHECK in a CREATE TABLE statement; an unterminated one is dropped.
func checks(sql string) []string {
	var out []string
	for _, at := range checkStart.FindAllStringIndex(sql, -1) {
		depth := 1
		for i, r := range sql[at[1]:] {
			depth += map[rune]int{'(': 1, ')': -1}[r]
			if depth == 0 {
				out = append(out, sql[at[1]:at[1]+i])
				break
			}
		}
	}
	return out
}

var checkStart = regexp.MustCompile(`\bCHECK\s*\(`)

// expr normalises a PostgreSQL expression to SQLite's spelling: no casts, no outer parentheses.
func expr(e string) string {
	for _, cast := range []string{"::text", "::boolean", "::bigint", "::integer"} {
		e = strings.ReplaceAll(e, cast, "")
	}
	for strings.HasPrefix(e, "(") && strings.HasSuffix(e, ")") && len(checks("CHECK "+e)) == 1 && checks("CHECK " + e)[0] == e[1:len(e)-1] {
		e = e[1 : len(e)-1]
	}
	return e
}

func column(name, typ string, notNull bool, dflt string) string {
	class, ok := typeClass[typ]
	if !ok {
		class = "unknown:" + typ
	}
	null := "null"
	if notNull {
		null = "not null"
	}
	d := name + " " + class + " " + null
	if dflt != "" {
		d += " default " + dflt
	}
	return d
}

func describeSQLite(t *testing.T, db *store.DB) schema {
	s := schema{}
	for _, tr := range rowsOf(t, db, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`) {
		table := tr[0]
		var desc []string
		var pk []string
		// A primary-key column counts as NOT NULL, as on PostgreSQL.
		for _, c := range rowsOf(t, db, `SELECT name, type, "notnull", pk, coalesce(dflt_value, '') FROM pragma_table_info($1)
				ORDER BY pk, cid`, table) {
			desc = append(desc, column(c[0], c[1], c[2] == "1" || c[3] != "0", c[4]))
			if c[3] != "0" {
				pk = append(pk, c[0])
			}
		}
		if len(pk) > 0 {
			desc = append(desc, "pk("+strings.Join(pk, ", ")+")")
		}
		for _, check := range checks(rowsOf(t, db, `SELECT sql FROM sqlite_schema WHERE name = $1`, table)[0][0]) {
			desc = append(desc, "check "+check)
		}
		for _, ix := range rowsOf(t, db, `SELECT l.name, l."unique", l.origin, coalesce(m.sql, '') FROM pragma_index_list($1) l
				LEFT JOIN sqlite_schema m ON m.name = l.name`, table) {
			if ix[2] == "pk" {
				continue
			}
			var cols []string
			for _, c := range rowsOf(t, db, `SELECT name FROM pragma_index_info($1) ORDER BY seqno`, ix[0]) {
				cols = append(cols, c[0])
			}
			_, where, _ := strings.Cut(ix[3], " WHERE ")
			desc = append(desc, index(ix[1] == "1", cols, where))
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

func index(unique bool, cols []string, where string) string {
	kind := "index"
	if unique {
		kind = "unique"
	}
	d := kind + "(" + strings.Join(cols, ", ") + ")"
	if where != "" {
		d += " where " + where
	}
	return d
}

func describePostgres(t *testing.T, db *store.DB) schema {
	s := schema{}
	for _, tr := range rowsOf(t, db, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`) {
		table := tr[0]
		var desc []string
		for _, c := range rowsOf(t, db, `SELECT column_name, data_type, is_nullable, coalesce(column_default, '')
			FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1`, table) {
			desc = append(desc, column(c[0], c[1], c[2] == "NO", expr(c[3])))
		}
		for _, c := range rowsOf(t, db, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
			WHERE contype = 'c' AND conrelid = $1::regclass`, table) {
			desc = append(desc, "check "+expr(strings.TrimPrefix(c[0], "CHECK ")))
		}
		for _, ix := range rowsOf(t, db, `SELECT ix.indisprimary::text, ix.indisunique::text, coalesce(pg_get_expr(ix.indpred, ix.indrelid), ''),
				array_to_string(ARRAY(SELECT a.attname FROM unnest(ix.indkey::int2[]) WITH ORDINALITY k(n, o)
					JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.n ORDER BY k.o), ',')
			FROM pg_index ix WHERE ix.indrelid = $1::regclass`, table) {
			cols := strings.Split(ix[3], ",")
			if ix[0] == "true" {
				desc = append(desc, "pk("+strings.Join(cols, ", ")+")")
				continue
			}
			desc = append(desc, index(ix[1] == "true", cols, expr(ix[2])))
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

// TestUsernameRulePerDialect: usernames are unique ignoring ASCII case. SQLite says so with NOCASE; PostgreSQL
// with bytewise text ("C" on every kit text column), UNIQUE, and a CHECK that keeps them lowercase.
func TestUsernameRulePerDialect(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		db := storetest.Open(t, driver)
		s, err := Stream(db.Dialect())
		if err != nil {
			t.Fatal(err)
		}
		if err := migrate.Run(context.Background(), db, s); err != nil {
			t.Fatal(err)
		}
		users := describe(t, db)["users"]
		if !slices.Contains(users, "unique(username)") {
			t.Errorf("%s: users lacks unique(username): %q", driver, users)
		}
		switch driver {
		case "sqlite":
			sql := rowsOf(t, db, `SELECT sql FROM sqlite_schema WHERE name = 'users'`)[0][0]
			if !strings.Contains(strings.Join(strings.Fields(sql), " "), "username TEXT NOT NULL UNIQUE COLLATE NOCASE") {
				t.Errorf("sqlite: username is not UNIQUE COLLATE NOCASE: %s", sql)
			}
		case "postgres":
			if !slices.Contains(users, "check username = lower(username)") {
				t.Errorf("postgres: users lacks the lowercase CHECK: %q", users)
			}
			for _, c := range rowsOf(t, db, `SELECT table_name || '.' || column_name || ' ' || coalesce(collation_name, 'default')
				FROM information_schema.columns WHERE table_schema = current_schema() AND data_type = 'text'
				AND collation_name IS DISTINCT FROM 'C'`) {
				t.Errorf("postgres: text column not bytewise: %s", c[0])
			}
		}
	}
}

func TestChecksParser(t *testing.T) {
	for sql, want := range map[string][]string{
		"CREATE TABLE t (a INTEGER CHECK (a IN (0, 1)), b TEXT CHECK(b <> ''))": {"a IN (0, 1)", "b <> ''"},
		"CREATE TABLE t (a INTEGER CHECK (a > (1)) STRICT":                      {"a > (1)"},
		"CREATE TABLE t (a INTEGER CHECK (a > 0":                                nil,
		"CREATE TABLE t (a INTEGER)":                                            nil,
	} {
		if got := checks(sql); !slices.Equal(got, want) {
			t.Errorf("checks(%q) = %q, want %q", sql, got, want)
		}
	}
}
