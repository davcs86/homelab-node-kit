package scaffold

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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

// TestPostgresTenantConnectsThroughItsSecrets: the connection string is an owner secret reaching DATABASE_URL;
// the server's CA certificate, the only form of file the schema carries being a secret, is mounted read-only
// at databaseCAPath; there is no volume to snapshot, so no backup entry.
func TestPostgresTenantConnectsThroughItsSecrets(t *testing.T) {
	dir := generatedRepos(t)[postgresConfig]
	m := manifestOf(t, dir)
	secrets := m["secrets"].(map[string]any)
	for _, name := range []string{"database_url", "database_ca"} {
		if want := map[string]any{"source": "owner", "type": "string"}; !reflect.DeepEqual(secrets[name], want) {
			t.Errorf("secrets.%s = %v, want %v", name, secrets[name], want)
		}
	}
	api := m["services"].(map[string]any)["api"].(map[string]any)
	wantFile := map[string]any{"path": databaseCAPath, "secret": "database_ca", "uid": 10001, "mode": "0444"}
	if files, _ := api["files"].([]any); len(files) != 1 || !reflect.DeepEqual(files[0], wantFile) {
		t.Errorf("services.api.files = %v, want [%v]", api["files"], wantFile)
	}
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
	for _, want := range []string{
		"the platform owner creates this service's database and role on the server by hand",
		"sslmode=verify-full&sslrootcert=" + databaseCAPath,
		"refuses `disable`, `allow`, `prefer` and `require`",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf(".agents/nodekit.md lacks %q", want)
		}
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
		if !strings.Contains(line, "database_url") && !strings.Contains(line, "database_ca") {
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
	for _, want := range []string{"secrets.database_url", "services.api.env.DATABASE_URL", "secrets.database_ca", "services.api.files"} {
		if !strings.Contains(got, want) {
			t.Errorf("check does not name %s; problems:\n%s", want, got)
		}
	}
}

// TestPostgresImageHasOneSource: render.go holds the pinned image and its initdb arguments; the kit's CI and every
// generated file use those values and spell no other PostgreSQL image.
func TestPostgresImageHasOneSource(t *testing.T) {
	// The generated-tenant job lives in generate.yml, which ci.yml and release.yml call.
	ci := read(t, filepath.Join(kitPath, ".."), ".github/workflows/ci.yml") + read(t, filepath.Join(kitPath, ".."), ".github/workflows/generate.yml")
	images := regexp.MustCompile(`(?m)^\s*image: (postgres:\S+)$`).FindAllStringSubmatch(ci, -1)
	args := regexp.MustCompile(`POSTGRES_INITDB_ARGS(?:: |=)([^"\n]+)`).FindAllStringSubmatch(ci, -1)
	if len(images) != 2 || len(args) != 3 {
		t.Fatalf("ci.yml and generate.yml have %d PostgreSQL services and %d initdb arguments, want 2 services and 3 servers", len(images), len(args))
	}
	for _, image := range images {
		if image[1] != postgresImage {
			t.Errorf("the kit's CI runs %s, render.go pins %s", image[1], postgresImage)
		}
	}
	for _, arg := range args {
		if arg[1] != postgresInitDBArgs {
			t.Errorf("the kit's CI initialises a server with %s, render.go pins %s", arg[1], postgresInitDBArgs)
		}
	}
	anyImage := regexp.MustCompile(`postgres:[0-9]\S*`)
	if spelled := anyImage.FindAllString(ci, -1); len(spelled) != 3 {
		t.Errorf("the kit's CI spells %d PostgreSQL images, want 3 (two services and the TLS server)", len(spelled))
	} else {
		for _, img := range spelled {
			if img != postgresImage {
				t.Errorf("the kit's CI runs %s, render.go pins %s", img, postgresImage)
			}
		}
	}
	err := fs.WalkDir(templates, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := templates.ReadFile(p)
		if anyImage.Match(b) {
			t.Errorf("template %s spells a PostgreSQL image; use [[.PostgresImage]]", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	generated := read(t, generatedRepos(t)[postgresConfig], ".github/workflows/ci.yml")
	if !strings.Contains(generated, "image: "+postgresImage) || !strings.Contains(generated, "POSTGRES_INITDB_ARGS: "+postgresInitDBArgs) {
		t.Errorf("the generated ci.yml does not run %s with %s", postgresImage, postgresInitDBArgs)
	}
}

// TestPgBouncerIsPinnedOnce: CI's PgBouncer is the platform's PGDG package at its exact version on a digest-pinned
// Debian 13, both pinned in testdata/pgbouncer/Dockerfile only; ci.yml builds that and installs no PgBouncer itself.
func TestPgBouncerIsPinnedOnce(t *testing.T) {
	const version = "1.26.0-4.pgdg13+1"
	root := filepath.Join(kitPath, "..")
	dockerfile := read(t, root, "testdata/pgbouncer/Dockerfile")
	froms := regexp.MustCompile(`(?m)^FROM (\S+)`).FindAllStringSubmatch(dockerfile, -1)
	base := regexp.MustCompile(`^debian:13\.[0-9]+-slim@sha256:[0-9a-f]{64}$`)
	if len(froms) != 2 || froms[0][1] != froms[1][1] || !base.MatchString(froms[0][1]) {
		t.Errorf("the PgBouncer image's stages are not one digest-pinned Debian 13: %v", froms)
	}
	const fingerprint = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
	if !strings.Contains(dockerfile, `awk -F: '/^fpr/{print $10; exit}')" = `+fingerprint) {
		t.Error("the image build does not check the PGDG key's fingerprint")
	}
	if strings.Count(dockerfile, "pgbouncer="+version) != 1 || strings.Count(dockerfile, "pgbouncer=") != 1 {
		t.Errorf("the Dockerfile does not install exactly pgbouncer=%s", version)
	}
	ci := read(t, root, ".github/workflows/ci.yml")
	if strings.Contains(ci, "pgbouncer=") || strings.Contains(ci, "install pgbouncer") || !strings.Contains(ci, "docker build -q -t nodekit-pgbouncer ../testdata/pgbouncer") {
		t.Error("ci.yml must run PgBouncer only from testdata/pgbouncer")
	}
}
