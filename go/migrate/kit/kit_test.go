package kit

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

var insertUsers = regexp.MustCompile(`(?i)\binsert\b[^;]*\binto\s+"?users"?\b`)

func TestNoUserInAnyMigration(t *testing.T) {
	n := 0
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		n++
		body, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		if insertUsers.Match(body) {
			t.Errorf("%s inserts into users", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no migration files embedded")
	}
}

func TestStreamIsNamedKitAndRefusesUnknownDialect(t *testing.T) {
	s, err := Stream("sqlite")
	if err != nil || s.Name != "kit" || s.Dialect != "sqlite" {
		t.Fatalf("got %+v, %v", s, err)
	}
	if _, err := fs.ReadFile(s.FS, "0001_identity.sql"); err != nil {
		t.Fatalf("stream FS is not the dialect's directory: %v", err)
	}
	if _, err := Stream("oracle"); err == nil {
		t.Fatal("unknown dialect accepted")
	}
}
