package scaffold

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var ssoConfigs = map[string]string{
	"sso only":      strings.NewReplacer("parts: [api]", "parts: [api, ui, mcp]", "identity: [local]", "identity: [sso]").Replace(baseConfig),
	"local and sso": strings.NewReplacer("parts: [api]", "parts: [api, ui, mcp]", "identity: [local]", "identity: [local, sso]").Replace(baseConfig),
}

// limitation is the generated notes' sentence for a platform schema without roles and groups.
const limitation = "because without role groups everyone's sign-in through the provider is refused"

// withSchema makes generated manifests follow schema for the rest of the test.
func withSchema(t *testing.T, schema []byte) {
	t.Helper()
	set := func(b []byte) {
		edgeSchema.Lock()
		edgeSchema.json, edgeSchema.compiled = b, nil
		edgeSchema.Unlock()
	}
	set(schema)
	t.Cleanup(func() { set(vendoredSchemaJSON) })
}

// schemaWithoutRoleGroups is the vendored schema with top-level roles and every OIDC client's groups removed: a
// platform from before they existed.
func schemaWithoutRoleGroups(t *testing.T) []byte {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal(vendoredSchemaJSON, &s); err != nil {
		t.Fatal(err)
	}
	delete(s["properties"].(map[string]any), "roles")
	client := s["$defs"].(map[string]any)["oidc_client"].(map[string]any)
	for _, kind := range client["oneOf"].([]any) {
		delete(kind.(map[string]any)["properties"].(map[string]any), "groups")
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rendered(t *testing.T, config string) map[string][]byte {
	t.Helper()
	cfg, err := ParseConfig([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	files, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		out[f.Path] = f.Data
	}
	return out
}

// assertRoleGroups checks a generated SSO tenant against the schema in force: with the keys, its manifest lists every
// role and asks for groups on each OIDC client; without, it carries neither and the notes say what to add. Either way
// the manifest validates.
func assertRoleGroups(t *testing.T, files map[string][]byte, keys bool) {
	t.Helper()
	manifest := files[ManifestFile]
	if err := ValidateManifest(manifest); err != nil {
		t.Fatalf("the manifest does not validate: %v", err)
	}
	var m struct {
		Roles *[]string        `yaml:"roles"`
		OIDC  []map[string]any `yaml:"oidc"`
	}
	if err := yaml.Unmarshal(manifest, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.OIDC) != 2 {
		t.Fatalf("oidc clients %v, want a web and an mcp client", m.OIDC)
	}
	notes := strings.Join(strings.Fields(string(files[".agents/nodekit.md"])), " ")
	for _, p := range []string{"MCP never creates an account there", "signs in once through the web app first",
		"gets an account on first MCP use", "until then MCP answers 403 naming that remedy"} {
		if !strings.Contains(notes, p) {
			t.Errorf("the notes do not say %q", p)
		}
	}
	if keys {
		if m.Roles == nil || !slices.Equal(*m.Roles, generatedRoles()) {
			t.Errorf("roles %v, want %v", m.Roles, generatedRoles())
		}
		for _, c := range m.OIDC {
			if c["groups"] != true {
				t.Errorf("the %v client does not ask for groups", c["client"])
			}
		}
		if strings.Contains(notes, limitation) {
			t.Error("the notes ask to add by hand keys the manifest already has")
		}
		return
	}
	if m.Roles != nil {
		t.Errorf("roles %v under a schema without them", *m.Roles)
	}
	for _, c := range m.OIDC {
		if _, ok := c["groups"]; ok {
			t.Errorf("the %v client has groups under a schema without them", c["client"])
		}
	}
	if !strings.Contains(notes, limitation) {
		t.Error("the notes lack the sentence saying what to add once the platform supports it")
	}
}

// TestSSOManifestFollowsTheVendoredSchema arms itself from the vendored schema: whichever keys it defines, the
// generated SSO tenant must match. Since homelab-edge bf8e5f1 it defines roles and groups.
func TestSSOManifestFollowsTheVendoredSchema(t *testing.T) {
	for name, config := range ssoConfigs {
		t.Run(name, func(t *testing.T) { assertRoleGroups(t, rendered(t, config), schemaHasRoleGroups()) })
	}
}

// TestVendoredSchemaDefinesRoleGroups pins, apart from schemaHasRoleGroups, what the copy recorded in
// edgeschema/SOURCE (edgeRulesCommit) holds, so a change of shape cannot make detector and test agree on "none".
func TestVendoredSchemaDefinesRoleGroups(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("edgeschema", "SOURCE"))
	if err != nil || !strings.Contains(string(source), "at commit "+edgeRulesCommit+".") {
		t.Fatalf("edgeschema/SOURCE records another commit (%v): check the new copy and update this pin", err)
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Defs       map[string]struct {
			OneOf []struct {
				Properties map[string]struct {
					Type  string `json:"type"`
					Const string `json:"const"`
				} `json:"properties"`
			} `json:"oneOf"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(vendoredSchemaJSON, &s); err != nil {
		t.Fatal(err)
	}
	if s.Properties["roles"] == nil {
		t.Error("no top-level roles")
	}
	kinds := map[string]bool{}
	for _, c := range s.Defs["oidc_client"].OneOf {
		if c.Properties["groups"].Type == "boolean" {
			kinds[c.Properties["client"].Const] = true
		}
	}
	if !kinds["web"] || !kinds["mcp"] {
		t.Errorf("groups: boolean on clients %v, want web and mcp", kinds)
	}
	if !schemaHasRoleGroups() {
		t.Error("the detector does not see what the schema defines")
	}
}

// TestSSOManifestUnderASchemaWithoutRoleGroups keeps a kit pointed at an older platform covered: no keys, the notes'
// sentence instead.
func TestSSOManifestUnderASchemaWithoutRoleGroups(t *testing.T) {
	withSchema(t, schemaWithoutRoleGroups(t))
	if schemaHasRoleGroups() {
		t.Fatal("the derived schema still defines roles and groups")
	}
	for name, config := range ssoConfigs {
		t.Run(name, func(t *testing.T) { assertRoleGroups(t, rendered(t, config), false) })
	}
}

// TestLocalTenantManifestHasNoSSOKeys: without sso nothing about single sign-on is generated.
func TestLocalTenantManifestHasNoSSOKeys(t *testing.T) {
	files := rendered(t, uiMCPConfig)
	for _, key := range []string{"roles:", "oidc:", "groups", "OIDC_", "session_seal_key", "needs_sso_issuer"} {
		if strings.Contains(string(files[ManifestFile]), key) {
			t.Errorf("a local tenant's manifest holds %q", key)
		}
	}
}

// writeRendered writes the files Notices reads.
func writeRendered(t *testing.T, config string, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	files[ConfigFile] = []byte(config)
	for _, p := range []string{ConfigFile, RolesFile, ManifestFile} {
		path := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, files[p], 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func roleGroupNotices(dir string) []string {
	var out []string
	for _, n := range Notices(dir) {
		if strings.HasPrefix(n, ManifestFile) {
			out = append(out, n)
		}
	}
	return out
}

// TestCheckNoticesMissingRoleGroupKeys: an SSO tenant whose edge-tenant.yml (its own, never rewritten) lacks keys
// the vendored schema supports is told which, without failing check; under a schema without them, nothing is said.
func TestCheckNoticesMissingRoleGroupKeys(t *testing.T) {
	config := ssoConfigs["local and sso"]
	files := rendered(t, config)
	dir := writeRendered(t, config, files)
	if n := roleGroupNotices(dir); len(n) != 0 {
		t.Fatalf("a freshly generated tenant: %v", n)
	}
	old := strings.NewReplacer(", groups: true", "").Replace(string(files[ManifestFile]))
	var kept []string
	for _, line := range strings.Split(old, "\n") {
		if !strings.HasPrefix(line, "roles:") {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	n := roleGroupNotices(dir)
	if len(n) != 1 {
		t.Fatalf("notices %v, want one", n)
	}
	for _, want := range []string{"roles: admin", "groups: true on the oidc client web", "groups: true on the oidc client mcp"} {
		if !strings.Contains(n[0], want) {
			t.Errorf("the notice does not name %q:\n%s", want, n[0])
		}
	}
	withSchema(t, schemaWithoutRoleGroups(t))
	if n := roleGroupNotices(dir); len(n) != 0 {
		t.Fatalf("under a schema without the keys: %v", n)
	}
}

// TestRoleNamesMustBeGroupNamesWithADirectorySource: with sso, check refuses a role the platform would refuse as a
// group; a local-only tenant keeps the kit's wider role names.
func TestRoleNamesMustBeGroupNamesWithADirectorySource(t *testing.T) {
	sso, err := ParseConfig([]byte(ssoConfigs["sso only"]))
	if err != nil {
		t.Fatal(err)
	}
	local, err := ParseConfig([]byte(baseConfig))
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{"a_b", "a.b", "Admin", "admin-", "2fa", strings.Repeat("r", 33)}
	good := []string{"admin", "read-only", "r2", strings.Repeat("r", 32)}
	problems := sso.roleProblems(slices.Concat(bad, good))
	if len(problems) != len(bad) {
		t.Fatalf("problems %v, want one per %v", problems, bad)
	}
	for i, r := range bad {
		if !strings.Contains(problems[i], `role "`+r+`"`) || !strings.Contains(problems[i], "reports-"+r) {
			t.Errorf("problem %q does not name role %q and its group", problems[i], r)
		}
	}
	if p := local.roleProblems(bad); len(p) != 0 {
		t.Fatalf("a local-only tenant: %v", p)
	}
}

// TestE2ENamesNoSampleRole: roles.yaml is the tenant's and upgrade never rewrites it, so the kit's end-to-end files
// take roles from it at test time (scripts/ui-e2e.sh) and name no role of the sample set, however quoted.
func TestE2ENamesNoSampleRole(t *testing.T) {
	sample := generatedRoles()
	for _, want := range []string{"admin", "member"} {
		if !slices.Contains(sample, want) {
			t.Fatalf("the sample role set has no %s role; this test no longer proves anything", want)
		}
	}
	configs := maps.Clone(ssoConfigs)
	configs["local"] = uiMCPConfig
	for name, config := range configs {
		for path, data := range rendered(t, config) {
			if !strings.HasPrefix(path, "ui/e2e/") && path != "scripts/ui-e2e.sh" && path != "scripts/smoke.sh" {
				continue
			}
			for _, role := range sample {
				q, r := "['\"`]", regexp.QuoteMeta(role)
				named := regexp.MustCompile(q + r + q + "|-" + r + q + "|--role " + r + "\\b")
				if loc := named.FindIndex(data); loc != nil {
					t.Errorf("%s: %s names the sample role %q: %q", name, path, role, data[loc[0]:loc[1]])
				}
			}
		}
	}
}
