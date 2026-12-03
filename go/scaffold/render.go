package scaffold

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"text/template"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// Header marks a kit-owned file; it is the first line, or the second after a shebang or a front matter's opening ---.
const Header = "nodekit: generated, do not edit"

// KitModule is the kit's Go module, which a tenant repository requires at its kit version.
var KitModule = strings.TrimSuffix(reflect.TypeFor[Config]().PkgPath(), "/scaffold")

// goVersion is the go directive of a tenant's go.mod; it follows the kit's.
const goVersion = "1.27.4"

// codegenRepository is the kit publisher's codegen image, tagged with the kit version.
const codegenRepository = "ghcr.io/davcs86/homelab-node-kit/codegen"

// The runtime bases of the generated images; every generated Dockerfile must use these.
const (
	apiRuntimeImage = "gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5"
	uiRuntimeImage  = "node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4"
)

// postgresImage is the platform's pinned PostgreSQL client and server image, whose major is the server's; the
// smoke and end-to-end scripts and CI run the database a PostgreSQL tenant's tests need from it.
const postgresImage = "postgres:18.6-alpine@sha256:10a5c69a83035ab5239f5620d708520e8b28f5aa1f2b20143e6024532edadfb5"

// lldapImage is the platform's pinned directory image (LLDAP), which the LDAP integration test and an LDAP tenant's
// smoke and end-to-end scripts start: the kit tests against the directory the platform runs.
const lldapImage = "lldap/lldap:v0.6.3-alpine-rootless@sha256:ba2c50930ea998eefd5454aa678a7977448019248b1827da87d330df0b71c284"

// databaseCAPath is where a PostgreSQL tenant's API reads the server's CA certificate, mounted read-only from the
// owner secret database_ca; DATABASE_URL names it in sslrootcert.
const databaseCAPath = "/etc/ssl/database-ca.pem"

// postgresInitDBArgs give CI's test server a non-C, non-English collation, so tests prove they rely on none.
const postgresInitDBArgs = "--locale-provider=icu --icu-locale=tr-TR"

// uiPort is the UI's port, in its image and in the manifest.
const uiPort = 3000

// mcpPort is the API's MCP listener, the one the manifest routes to; 8080 is never routed.
const mcpPort = 8081

// mcpBodyLimit is the route's body_limit; it must equal mcp.MaxBodyBytes, the listener's cap (a test holds it).
const mcpBodyLimit = 1 << 20

// SumFile records the hash of every kit-owned file as nodekit last wrote it.
const SumFile = "nodekit.sum"

// ManifestFile is the tenant's manifest for the edge platform.
const ManifestFile = "edge-tenant.yml"

// Owner says who changes a file after it is first written.
type Owner int

const (
	// Kit files carry Header and are rewritten by add, upgrade and gen; check fails when they drift.
	Kit Owner = iota
	// Tenant files are written once, when absent, and never touched again.
	Tenant
)

// File is one generated file. Link, when set, makes it a symbolic link to Link and Data is unused.
type File struct {
	Path  string
	Owner Owner
	Data  []byte
	Mode  fs.FileMode
	Link  string
}

// Part is a unit of a tenant repository that nodekit.yaml's parts can select.
type Part struct {
	Files func(Config) ([]File, error)
	// Manifest, when set, returns the edge-tenant.yml entries the part needs; check requires them.
	Manifest func(Config) ([]byte, error)
}

var (
	partsMu sync.RWMutex
	parts   = map[string]Part{
		"api": {Files: apiFiles, Manifest: templateManifest("api")},
		"ui":  {Files: uiFiles, Manifest: templateManifest("ui")},
		"mcp": {Files: templateFiles("mcp"), Manifest: templateManifest("mcp")},
	}
)

// RegisterPart makes a part available by name; registering a name twice panics.
func RegisterPart(name string, p Part) {
	partsMu.Lock()
	defer partsMu.Unlock()
	if _, ok := parts[name]; ok {
		panic("scaffold: part " + name + " is already registered")
	}
	parts[name] = p
}

//go:embed all:templates
var templates embed.FS

// data is what the templates see.
type data struct {
	Config
	// Pkg is the proto package's first segment and its directory; GoPkg is its Go package name.
	Pkg, GoPkg, Service     string
	ImageRepo, CodegenImage string
	KitModule               string
	Header                  string
	// HasLocal, HasSSO and HasLDAP are set when identity lists local, sso and ldap; HasPassword when people sign in
	// with a password (local or ldap). AuthModes are the AUTH_MODE values they allow (local: passwords, oidc, both),
	// DefaultAuthMode the one used when AUTH_MODE is unset.
	HasLocal, HasSSO, HasLDAP, HasPassword bool
	AuthModes                              []string
	DefaultAuthMode                        string
	// LDAPImage is the directory the smoke and end-to-end scripts start; LDAPKey is set when the vendored platform
	// schema defines ldap, so the manifest asks for the directory.
	LDAPImage string
	LDAPKey   bool
	// RoleGroups is set for an SSO tenant when the vendored platform schema defines top-level roles and groups
	// on OIDC clients; RoleList for a tenant with a directory source when it defines top-level roles. Roles are
	// the generated role set's names, which the manifest's roles then lists.
	RoleGroups, RoleList bool
	Roles                []string
	// HasUI is set when parts holds ui; KitPackageVersion is the kit's npm package version.
	HasUI                           bool
	UIImageRepo, KitPackageVersion  string
	APIRuntimeImage, UIRuntimeImage string
	UIPort                          int
	// HasMCP is set when parts holds mcp; MCPPort is the MCP listener and MCPBodyLimit its body cap.
	HasMCP                bool
	MCPPort, MCPBodyLimit int
	// ExternalAccounts is nodekit.yaml's external_accounts, provision when unset.
	ExternalAccounts string
	// Postgres is set when store is postgres; PostgresImage runs the database its tests and scripts need.
	Postgres                                          bool
	PostgresImage, PostgresInitDBArgs, DatabaseCAPath string
}

func newData(cfg Config) data {
	pascal := ""
	for _, w := range strings.Split(cfg.Name, "-") {
		r := []rune(w)
		pascal += string(unicode.ToUpper(r[0])) + string(r[1:])
	}
	return data{
		Config:       cfg,
		Pkg:          strings.ReplaceAll(cfg.Name, "-", "_"),
		GoPkg:        strings.ReplaceAll(cfg.Name, "-", "") + "v1",
		Service:      pascal + "Service",
		ImageRepo:    cfg.Image.Registry + "/" + cfg.Name + "-api",
		CodegenImage: CodegenImage(cfg.Kit),
		KitModule:    KitModule,
		Header:       Header,

		HasLocal:        cfg.hasSource("local"),
		HasSSO:          cfg.hasSource("sso"),
		HasLDAP:         cfg.hasSource("ldap"),
		HasPassword:     cfg.hasSource("local") || cfg.hasSource("ldap"),
		AuthModes:       authModes(cfg),
		DefaultAuthMode: defaultAuthMode(cfg),
		LDAPImage:       lldapImage,
		LDAPKey:         cfg.hasSource("ldap") && schemaHasLDAP(),
		RoleGroups:      cfg.hasSource("sso") && schemaHasRoleGroups(),
		RoleList:        cfg.hasDirectorySource() && schemaHasRoles(),
		Roles:           generatedRoles(),

		HasUI:             slices.Contains(cfg.Parts, "ui"),
		UIImageRepo:       cfg.Image.Registry + "/" + cfg.Name + "-ui",
		KitPackageVersion: npmVersion(cfg.Kit),
		APIRuntimeImage:   apiRuntimeImage,
		UIRuntimeImage:    uiRuntimeImage,
		UIPort:            uiPort,

		HasMCP:           slices.Contains(cfg.Parts, "mcp"),
		ExternalAccounts: cmp.Or(cfg.ExternalAccounts, "provision"),
		MCPPort:          mcpPort,
		MCPBodyLimit:     mcpBodyLimit,

		Postgres:           cfg.Store == "postgres",
		PostgresImage:      postgresImage,
		PostgresInitDBArgs: postgresInitDBArgs,
		DatabaseCAPath:     databaseCAPath,
	}
}

// authModes are the AUTH_MODE values the configured sources allow: local (passwords, the tenant's or the
// directory's), oidc (single sign-on) and, with both kinds, both.
func authModes(cfg Config) []string {
	var modes []string
	if cfg.hasSource("local") || cfg.hasSource("ldap") {
		modes = append(modes, "local")
	}
	if cfg.hasSource("sso") {
		modes = append(modes, "oidc")
	}
	if len(modes) == 2 {
		modes = append(modes, "both")
	}
	return modes
}

// defaultAuthMode offers every configured source: both when there are two.
func defaultAuthMode(cfg Config) string {
	modes := authModes(cfg)
	return modes[len(modes)-1]
}

// generatedRoles are the role names of the roles.yaml a new tenant gets, sorted.
var generatedRoles = sync.OnceValue(func() []string {
	b, err := templates.ReadFile("templates/api/tenant/" + RolesFile + ".tmpl")
	if err != nil {
		panic(err)
	}
	var f struct {
		Roles map[string][]string `yaml:"roles"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		panic(err)
	}
	return slices.Sorted(maps.Keys(f.Roles))
})

// npmVersion is the version of the kit's npm packages at kit version v.
func npmVersion(v string) string { return strings.TrimPrefix(v, "v") }

// CodegenImage is the kit's codegen image at version.
func CodegenImage(version string) string {
	return codegenRepository + ":" + version
}

func execute(name string, src []byte, d data) ([]byte, error) {
	tmpl, err := template.New(name).Delims("[[", "]]").Option("missingkey=error").Parse(string(src))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// templateManifest renders templates/<dir>/manifest.yml.tmpl.
func templateManifest(dir string) func(Config) ([]byte, error) {
	return func(cfg Config) ([]byte, error) {
		p := path.Join("templates", dir, "manifest.yml.tmpl")
		src, err := templates.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return execute(p, src, newData(cfg))
	}
}

// templateFiles renders templates/<dir>/kit and templates/<dir>/tenant. In paths, __name__ and
// __pkg__ stand for the tenant name and proto package; every file ends in .tmpl.
func templateFiles(dir string) func(Config) ([]File, error) {
	return func(cfg Config) ([]File, error) {
		d := newData(cfg)
		var out []File
		for _, owner := range []Owner{Kit, Tenant} {
			root := path.Join("templates", dir, map[Owner]string{Kit: "kit", Tenant: "tenant"}[owner])
			if _, err := fs.Stat(templates, root); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			err := fs.WalkDir(templates, root, func(p string, e fs.DirEntry, err error) error {
				if err != nil || e.IsDir() {
					return err
				}
				src, err := templates.ReadFile(p)
				if err != nil {
					return err
				}
				rel := strings.TrimSuffix(strings.TrimPrefix(p, root+"/"), ".tmpl")
				rel = strings.NewReplacer("__name__", d.Name, "__pkg__", d.Pkg).Replace(rel)
				b, err := execute(p, src, d)
				if err != nil {
					return err
				}
				out = append(out, File{Path: rel, Owner: owner, Data: b})
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("scaffold: render %s: %w", dir, err)
			}
		}
		return out, nil
	}
}

// apiFiles renders templates/api and, with ldap among identity, templates/api-ldap: the test directory's script.
func apiFiles(cfg Config) ([]File, error) {
	files, err := templateFiles("api")(cfg)
	if err != nil || !cfg.hasSource("ldap") {
		return files, err
	}
	ldap, err := templateFiles("api-ldap")(cfg)
	return append(files, ldap...), err
}

// uiFiles renders templates/ui and, with sso among identity, templates/ui-sso: the relying party's routes; with ldap,
// templates/ui-ldap: the end-to-end tests of sign-in through the directory.
func uiFiles(cfg Config) ([]File, error) {
	files, err := templateFiles("ui")(cfg)
	for _, extra := range []string{"sso", "ldap"} {
		if err != nil || !cfg.hasSource(extra) {
			continue
		}
		var more []File
		more, err = templateFiles("ui-" + extra)(cfg)
		files = append(files, more...)
	}
	return files, err
}

// Render returns every file cfg generates, kit-owned ones with their header, sorted by path.
func Render(cfg Config) ([]File, error) {
	all, err := templateFiles("base")(cfg)
	if err != nil {
		return nil, err
	}
	all = append(all, File{Path: "CLAUDE.md", Owner: Kit, Link: "AGENTS.md"},
		File{Path: ".claude/skills", Owner: Kit, Link: "../.agents/skills"})
	partsMu.RLock()
	defer partsMu.RUnlock()
	for _, name := range cfg.Parts {
		p, ok := parts[name]
		if !ok {
			return nil, fmt.Errorf("scaffold: unknown part %q", name)
		}
		files, err := p.Files(cfg)
		if err != nil {
			return nil, err
		}
		all = append(all, files...)
	}
	seen := map[string]bool{}
	for i := range all {
		f := &all[i]
		if seen[f.Path] {
			return nil, fmt.Errorf("scaffold: %s is generated twice", f.Path)
		}
		seen[f.Path] = true
		if f.Mode == 0 {
			f.Mode = 0o644
			if strings.HasSuffix(f.Path, ".sh") {
				f.Mode = 0o755
			}
		}
		if f.Owner == Kit && f.Link == "" {
			if f.Data, err = withHeader(f.Path, f.Data); err != nil {
				return nil, err
			}
		}
	}
	all = append(all, sumFile(all))
	slices.SortFunc(all, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return all, nil
}

// withHeader puts Header first, in the comment syntax of the file's language, after any shebang; in Markdown that
// opens with front matter (a skill), inside it, which must stay first.
func withHeader(p string, body []byte) ([]byte, error) {
	var line string
	switch ext := path.Ext(p); {
	case ext == ".go" || ext == ".proto" || ext == ".ts" || path.Base(p) == "tsconfig.json":
		line = "// " + Header
	case ext == ".md" || ext == ".svelte":
		line = "<!-- " + Header + " -->"
	case ext == ".sql":
		line = "-- " + Header
	case ext == ".yaml" || ext == ".yml" || ext == ".sh" || ext == ".lock" || ext == ".sum" ||
		path.Base(p) == "Dockerfile" || path.Base(p) == ".dockerignore":
		line = "# " + Header
	default:
		return nil, fmt.Errorf("scaffold: no comment syntax known for kit-owned %s", p)
	}
	if path.Ext(p) == ".md" && bytes.HasPrefix(body, []byte("---\n")) {
		return slices.Concat([]byte("---\n# "+Header+"\n"), body[len("---\n"):]), nil
	}
	if bytes.HasPrefix(body, []byte("#!")) {
		shebang, rest, _ := bytes.Cut(body, []byte("\n"))
		return slices.Concat(shebang, []byte("\n"+line+"\n"), rest), nil
	}
	return slices.Concat([]byte(line+"\n"), body), nil
}

// digest is what SumFile records for f.
func digest(f File) string {
	h := sha256.New()
	if f.Link != "" {
		h.Write([]byte("symlink:" + f.Link))
	} else {
		h.Write(f.Data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sumFile(files []File) File {
	var kit []File
	for _, f := range files {
		if f.Owner == Kit {
			kit = append(kit, f)
		}
	}
	slices.SortFunc(kit, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	lines := make([]string, len(kit))
	for i, f := range kit {
		lines[i] = digest(f) + "  " + f.Path
	}
	return File{
		Path:  SumFile,
		Owner: Kit,
		Mode:  0o644,
		Data:  []byte("# " + Header + "\n" + strings.Join(lines, "\n") + "\n"),
	}
}
