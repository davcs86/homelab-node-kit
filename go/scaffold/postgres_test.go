package scaffold

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const postgresConfig = "api-ui-mcp-postgres.yaml"

func read(t *testing.T, dir, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPostgresTenantConnectsThroughOneSecret: the connection string is one owner secret reaching DATABASE_URL;
// there is no volume to snapshot, so no backup entry.
func TestPostgresTenantConnectsThroughOneSecret(t *testing.T) {
	dir := generatedRepos(t)[postgresConfig]
	m := manifestOf(t, dir)
	secret := m["secrets"].(map[string]any)["database_url"]
	if want := map[string]any{"source": "owner", "type": "string"}; !reflect.DeepEqual(secret, want) {
		t.Errorf("secrets.database_url = %v, want %v", secret, want)
	}
	api := m["services"].(map[string]any)["api"].(map[string]any)
	if env := api["env"].(map[string]any); env["DATABASE_URL"] != "${secret.database_url}" {
		t.Errorf("services.api.env.DATABASE_URL = %v", env["DATABASE_URL"])
	}
	if _, ok := api["volumes"]; ok {
		t.Error("services.api has a volume")
	}
	if _, ok := m["backup"]; ok {
		t.Error("the manifest declares a backup")
	}

	dockerfile := read(t, dir, "api/Dockerfile")
	for _, gone := range []string{"VOLUME", "DATA_DIR", "/data"} {
		if strings.Contains(dockerfile, gone) {
			t.Errorf("api/Dockerfile holds %s", gone)
		}
	}
	main := read(t, dir, "api/cmd/ledger-api/main.go")
	for _, want := range []string{`_ "` + KitModule + `/store/postgres"`, "`env:\"DATABASE_URL,required\"`", `Driver: "postgres", DSN: cfg.DatabaseURL`} {
		if !strings.Contains(main, want) {
			t.Errorf("main.go lacks %s", want)
		}
	}
	if strings.Contains(main, "DATA_DIR") {
		t.Error("main.go reads DATA_DIR")
	}
	notes := strings.Join(strings.Fields(read(t, dir, ".agents/nodekit.md")), " ")
	if !strings.Contains(notes, "the platform owner creates this service's database and role on the server by hand") {
		t.Error(".agents/nodekit.md does not say who creates the database")
	}
	for _, sqliteOnly := range []string{"STRICT", "?, ?"} {
		for _, p := range []string{"api/internal/store/migrations/0001_items.sql", "api/internal/store/items.go"} {
			if strings.Contains(read(t, dir, p), sqliteOnly) {
				t.Errorf("%s holds SQLite's %s", p, sqliteOnly)
			}
		}
	}
}

func TestCheckRequiresTheDatabaseSecret(t *testing.T) {
	dir := generatedRepos(t)[postgresConfig]
	cfg, err := readConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	edited := t.TempDir()
	var kept []string
	for _, line := range strings.Split(read(t, dir, ManifestFile), "\n") {
		if !strings.Contains(line, "database_url") {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(filepath.Join(edited, ManifestFile), []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	problems, err := manifestProblems(edited, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(problems, "\n")
	for _, want := range []string{"secrets.database_url", "services.api.env.DATABASE_URL"} {
		if !strings.Contains(got, want) {
			t.Errorf("check does not name %s; problems:\n%s", want, got)
		}
	}
}
