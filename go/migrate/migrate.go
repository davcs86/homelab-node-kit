// Package migrate applies numbered SQL files from independent streams, each with its own version row.
package migrate

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"

	"github.com/davcs86/homelab-node-kit/go/store"
)

// Stream is one numbered sequence of migrations, for example the kit's or the tenant's.
type Stream struct {
	// Name keys the stream's version row.
	Name string
	// FS holds NNNN_name.sql files at its root, numbered from 0001; other files are ignored.
	FS fs.FS
	// Dialect is the dialect the files are written in; it must be the open database's.
	Dialect string
}

var fileName = regexp.MustCompile(`^([0-9]{4})_.+\.sql$`)

// versionTables holds, per dialect, the table that keeps each stream's version.
var versionTables = map[string]string{
	"sqlite": `CREATE TABLE IF NOT EXISTS nodekit_schema_version (
	stream  TEXT PRIMARY KEY,
	version INTEGER NOT NULL
) STRICT`,
	"postgres": `CREATE TABLE IF NOT EXISTS nodekit_schema_version (
	stream  TEXT COLLATE "C" PRIMARY KEY,
	version INTEGER NOT NULL
)`,
}

const versionQuery = `SELECT coalesce(max(version), 0) FROM nodekit_schema_version WHERE stream = $1`

// lockName serialises migrators for the rest of a transaction (store.DB.LockTx).
const lockName = "nodekit.migrate"

// Run checks every stream, then applies each file above its stream's stored version, one transaction
// per file. A gap, a duplicate, a dialect mismatch or a stored version newer than the files is refused.
func Run(ctx context.Context, db *store.DB, streams ...Stream) error {
	plans := make([][]string, len(streams))
	seen := map[string]bool{}
	for i, s := range streams {
		if s.Name == "" || seen[s.Name] {
			return fmt.Errorf("migrate: stream %q is unnamed or given twice", s.Name)
		}
		seen[s.Name] = true
		if s.Dialect != db.Dialect() {
			return fmt.Errorf("migrate: stream %q is written for %q, the database is %q", s.Name, s.Dialect, db.Dialect())
		}
		if s.FS == nil {
			return fmt.Errorf("migrate: stream %q has no FS", s.Name)
		}
		files, err := list(s.FS)
		if err != nil {
			return fmt.Errorf("migrate: stream %q: %w", s.Name, err)
		}
		plans[i] = files
	}

	versionTable, ok := versionTables[db.Dialect()]
	if !ok {
		return fmt.Errorf("migrate: no version table for dialect %q", db.Dialect())
	}
	w := db.Writer()
	// A concurrent migrator can create the table first and fail this one; the retry then finds it.
	if _, err := w.ExecContext(ctx, versionTable); err != nil {
		if _, err := w.ExecContext(ctx, versionTable); err != nil {
			return fmt.Errorf("migrate: create version table: %w", err)
		}
	}
	from := make([]int, len(streams))
	for i, s := range streams {
		v, err := stored(ctx, db, s.Name)
		if err != nil {
			return err
		}
		if v > len(plans[i]) {
			return fmt.Errorf("migrate: stream %q is at version %d, newer than this binary's %d", s.Name, v, len(plans[i]))
		}
		from[i] = v
	}
	for i, s := range streams {
		for n := from[i]; n < len(plans[i]); n++ {
			name := plans[i][n]
			if err := apply(ctx, db, s, n+1, name); err != nil {
				return fmt.Errorf("migrate: stream %q: %s: %w", s.Name, name, err)
			}
		}
	}
	return nil
}

// list returns the stream's file names in order, where file n is at index n-1.
func list(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	byNumber := map[int]string{}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		m := fileName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("%s is not named NNNN_name.sql", e.Name())
		}
		n, _ := strconv.Atoi(m[1])
		if prev, ok := byNumber[n]; ok {
			return nil, fmt.Errorf("%s and %s are both number %04d", prev, e.Name(), n)
		}
		byNumber[n] = e.Name()
	}
	numbers := make([]int, 0, len(byNumber))
	for n := range byNumber {
		numbers = append(numbers, n)
	}
	sort.Ints(numbers)
	files := make([]string, len(numbers))
	for i, n := range numbers {
		if n != i+1 {
			return nil, fmt.Errorf("migration %04d is missing", i+1)
		}
		files[i] = byNumber[n]
	}
	return files, nil
}

func stored(ctx context.Context, db *store.DB, stream string) (int, error) {
	var v int
	err := db.Writer().QueryRowContext(ctx, versionQuery, stream).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("migrate: read version of stream %q: %w", stream, err)
	}
	return v, nil
}

// apply re-reads the version inside the transaction, under the lock: another process may have applied n already.
func apply(ctx context.Context, db *store.DB, s Stream, n int, name string) (err error) {
	body, err := fs.ReadFile(s.FS, name)
	if err != nil {
		return err
	}
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = db.LockTx(ctx, tx, lockName); err != nil {
		return err
	}
	var v int
	if err = tx.QueryRowContext(ctx, versionQuery, s.Name).Scan(&v); err != nil {
		return err
	}
	if v >= n {
		return tx.Rollback()
	}
	if v != n-1 {
		return fmt.Errorf("stored version %d, want %d", v, n-1)
	}
	if _, err = tx.ExecContext(ctx, string(body)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO nodekit_schema_version (stream, version) VALUES ($1, $2)
		ON CONFLICT (stream) DO UPDATE SET version = excluded.version`, s.Name, n); err != nil {
		return err
	}
	return tx.Commit()
}
