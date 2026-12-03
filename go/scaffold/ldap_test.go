package scaffold

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var ldapConfigs = map[string]string{
	"ldap only":      strings.NewReplacer("parts: [api]", "parts: [api, ui, mcp]", "identity: [local]", "identity: [ldap]").Replace(baseConfig),
	"local and ldap": strings.NewReplacer("parts: [api]", "parts: [api, ui]", "identity: [local]", "identity: [local, ldap]").Replace(baseConfig),
	"ldap and sso":   strings.NewReplacer("parts: [api]", "parts: [api, ui, mcp]", "identity: [local]", "identity: [ldap, sso]").Replace(baseConfig),
	"all three, postgres": strings.NewReplacer("parts: [api]", "parts: [api, ui, mcp]", "identity: [local]", "identity: [local, sso, ldap]",
		"store: sqlite", "store: postgres").Replace(baseConfig),
	"ldap, api only": strings.NewReplacer("identity: [local]", "identity: [ldap]").Replace(baseConfig),
}

// ldapLimitation is the generated notes' sentence for a platform schema without ldap.
const ldapLimitation = "The platform schema this kit vendors does not define `ldap` yet"

// definesLDAP reports whether v, a JSON schema or a manifest, holds a key named ldap anywhere: a property the schema
// defines, or an entry a manifest sets.
func definesLDAP(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "ldap" || definesLDAP(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, definesLDAP)
	}
	return false
}

// schemaWithoutLDAP is the vendored schema without the top-level ldap: a platform from before it existed.
func schemaWithoutLDAP(t *testing.T) []byte {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal(vendoredSchemaJSON, &s); err != nil {
		t.Fatal(err)
	}
	delete(s["properties"].(map[string]any), "ldap")
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// assertLDAPManifest checks a generated LDAP tenant against the schema in force: the manifest validates, holds ldap
// exactly when the schema defines it, and otherwise the notes say what to add by hand.
func assertLDAPManifest(t *testing.T, files map[string][]byte, schemaDefines bool) {
	t.Helper()
	if err := ValidateManifest(files[ManifestFile]); err != nil {
		t.Fatalf("the manifest does not validate: %v", err)
	}
	var m any
	if err := yaml.Unmarshal(files[ManifestFile], &m); err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(strings.Fields(string(files[".agents/nodekit.md"])), " ")
	switch has := definesLDAP(m); {
	case schemaDefines && !has:
		t.Error("the platform schema defines ldap and the generated manifest does not ask for it: generate it")
	case !schemaDefines && has:
		t.Error("the manifest asks for ldap under a schema without it")
	case !schemaDefines && !strings.Contains(notes, ldapLimitation):
		t.Error("the notes do not say what to add once the platform supports ldap")
	case schemaDefines && strings.Contains(notes, ldapLimitation):
		t.Error("the notes ask to add by hand a key the manifest already has")
	}
}

// TestLDAPManifestFollowsTheVendoredSchema arms itself from the vendored schema: as soon as it defines ldap anywhere,
// an LDAP tenant's manifest must ask for it. Since homelab-edge 09ce0ce it does, at the top level.
func TestLDAPManifestFollowsTheVendoredSchema(t *testing.T) {
	var s any
	if err := json.Unmarshal(vendoredSchemaJSON, &s); err != nil {
		t.Fatal(err)
	}
	for name, config := range ldapConfigs {
		t.Run(name, func(t *testing.T) { assertLDAPManifest(t, rendered(t, config), definesLDAP(s)) })
	}
}

// platformProvides is the generated notes' sentence once the schema defines ldap.
const platformProvides = "the platform gives the API its account in the directory and sets `LDAP_URL`, `LDAP_BASE_DN`, " +
	"`LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` and `LDAP_CA_FILE` itself"

// TestLDAPManifestAsksForTheDirectoryAndNothingElse: under the vendored schema an LDAP tenant's manifest sets the
// top-level ldap: true and declares nothing else for the directory: the platform sets the five settings and mounts the
// CA, and refuses a manifest that does. Check requires the key.
func TestLDAPManifestAsksForTheDirectoryAndNothingElse(t *testing.T) {
	for name, config := range ldapConfigs {
		t.Run(name, func(t *testing.T) {
			files := rendered(t, config)
			assertLDAPManifest(t, files, true)
			manifest := string(files[ManifestFile])
			if !strings.Contains(manifest, "\nldap: true\n") {
				t.Errorf("no top-level ldap: true:\n%s", manifest)
			}
			for _, owned := range []string{"LDAP_", "ldap_", "ldap-ca", "bind_password"} {
				if strings.Contains(manifest, owned) {
					t.Errorf("the manifest holds %q, which is the platform's", owned)
				}
			}
			notes := strings.Join(strings.Fields(string(files[".agents/nodekit.md"])), " ")
			if !strings.Contains(notes, platformProvides) || strings.Contains(notes, "by hand") && strings.Contains(notes, "LDAP_CA_FILE` as it") {
				t.Errorf("the notes do not say the platform provides the five settings, or still ask to add them by hand")
			}
			cfg, err := ParseConfig([]byte(config))
			if err != nil {
				t.Fatal(err)
			}
			snippet, err := partManifest(cfg, "api")
			if err != nil || !strings.Contains(string(snippet), "ldap: true") {
				t.Errorf("check does not require ldap: true (%v):\n%s", err, snippet)
			}
		})
	}
	if files := rendered(t, uiMCPConfig); definesLDAP(mustYAML(t, files[ManifestFile])) {
		t.Error("a local tenant asks for ldap")
	}
}

// TestLDAPManifestUnderASchemaWithoutLDAP keeps a kit pointed at an older platform covered: no key, the notes' sentence.
func TestLDAPManifestUnderASchemaWithoutLDAP(t *testing.T) {
	withSchema(t, schemaWithoutLDAP(t))
	for name, config := range ldapConfigs {
		t.Run(name, func(t *testing.T) { assertLDAPManifest(t, rendered(t, config), false) })
	}
}

func mustYAML(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestLDAPTenantsRender: every combination with ldap renders Go that parses, shell that bash accepts, password sign-in
// as AUTH_MODE local, a login page with the unavailable answer and the directory script; the roles key follows the
// schema as for single sign-on.
func TestLDAPTenantsRender(t *testing.T) {
	for name, config := range ldapConfigs {
		t.Run(name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(config))
			if err != nil {
				t.Fatal(err)
			}
			if modes := authModes(cfg); !slices.Contains(modes, "local") {
				t.Errorf("AUTH_MODE values %v: password sign-in is local", modes)
			}
			files := rendered(t, config)
			for p, b := range files {
				switch {
				case strings.HasSuffix(p, ".go"):
					if _, err := parser.ParseFile(token.NewFileSet(), p, b, parser.SkipObjectResolution); err != nil {
						t.Errorf("%s: %v", p, err)
					}
				case strings.HasSuffix(p, ".sh"):
					cmd := exec.Command("bash", "-n")
					cmd.Stdin = strings.NewReader(string(b))
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Errorf("%s: %v: %s", p, err, out)
					}
				}
			}
			if files["scripts/directory.sh"] == nil || !strings.Contains(string(files["scripts/directory.sh"]), lldapImage) {
				t.Error("no scripts/directory.sh starting the pinned directory image")
			}
			if login := files["ui/src/routes/login/+page.server.ts"]; slices.Contains(cfg.Parts, "ui") &&
				!strings.Contains(string(login), "Sign-in is unavailable right now, try again later") {
				t.Error("the login page has no answer for an unavailable directory")
			}
			var m struct {
				Roles []string `yaml:"roles"`
			}
			if err := yaml.Unmarshal(files[ManifestFile], &m); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(m.Roles, generatedRoles()) {
				t.Errorf("roles %v, want every role, %v: the platform makes the directory groups from them", m.Roles, generatedRoles())
			}
		})
	}
}

// TestLDAPIsNoPlannedSource: ldap is generated; a tenant without it gets no directory script.
func TestLDAPIsNoPlannedSource(t *testing.T) {
	if !slices.Contains(AvailableIdentitySources, "ldap") || slices.Contains(plannedSources, "ldap") {
		t.Fatalf("available %v, planned %v", AvailableIdentitySources, plannedSources)
	}
	if files := rendered(t, uiMCPConfig); files["scripts/directory.sh"] != nil || files["ui/e2e/ldap.spec.ts"] != nil {
		t.Error("a local tenant gets the directory's files")
	}
}

// TestUpgradeAddsLDAP: listing ldap in an existing tenant's identity and upgrading writes the directory's files, and
// check then passes with the tenant's own edge-tenant.yml unchanged.
func TestUpgradeAddsLDAP(t *testing.T) {
	dir := newRepo(t, baseConfig)
	manifest := snapshot(t, dir)[ManifestFile]
	config := filepath.Join(dir, ConfigFile)
	b, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(strings.Replace(string(b), "identity: [local]", "identity: [local, ldap]", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Upgrade(context.Background(), dir, "v0.0.1"); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, dir)
	if !strings.Contains(after[filepath.Join("scripts", "directory.sh")].data, lldapImage) {
		t.Error("upgrade wrote no scripts/directory.sh")
	}
	if !strings.Contains(after[filepath.Join("api", "cmd", "reports-api", "main.go")].data, "sessionsvc.WithLDAP") {
		t.Error("the entry point does not sign in through the directory")
	}
	if after[ManifestFile] != manifest {
		t.Error("upgrade rewrote edge-tenant.yml")
	}
	// The manifest is the tenant's: check names the key the platform needs, and passes once it is there.
	problems, err := Check(dir)
	if err != nil || len(problems) != 1 || !strings.Contains(problems[0], "ldap = true") {
		t.Fatalf("after upgrade: problems %v, err %v; want the missing ldap: true", problems, err)
	}
	appendTo(t, filepath.Join(dir, ManifestFile), "ldap: true\n")
	if problems, err := Check(dir); err != nil || len(problems) > 0 {
		t.Fatalf("with ldap: true: problems %v, err %v", problems, err)
	}
	if err := CheckManifest(dir); err != nil {
		t.Fatal(err)
	}
}
