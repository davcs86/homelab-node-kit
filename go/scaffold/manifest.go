package scaffold

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

//go:embed edgeschema/tenant-manifest.schema.json
var vendoredSchemaJSON []byte

const manifestSchemaURL = "tenant-manifest.schema.json"

// edgeSchema is the platform schema generated manifests follow: the vendored copy, which only tests replace.
var edgeSchema = struct {
	sync.Mutex
	json     []byte
	compiled *jsonschema.Schema
}{json: vendoredSchemaJSON}

func manifestSchema() (*jsonschema.Schema, error) {
	edgeSchema.Lock()
	defer edgeSchema.Unlock()
	if edgeSchema.compiled != nil {
		return edgeSchema.compiled, nil
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(edgeSchema.json))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(manifestSchemaURL, doc); err != nil {
		return nil, err
	}
	edgeSchema.compiled, err = c.Compile(manifestSchemaURL)
	return edgeSchema.compiled, err
}

// schemaHasRoleGroups reports whether the platform schema defines top-level roles and groups on both kinds of
// OIDC client: the keys that make the platform create <tenant>-<role> groups and release the groups claim.
func schemaHasRoleGroups() bool {
	edgeSchema.Lock()
	b := edgeSchema.json
	edgeSchema.Unlock()
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Defs       struct {
			OIDCClient struct {
				OneOf []struct {
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"oneOf"`
			} `json:"oidc_client"`
		} `json:"$defs"`
	}
	if json.Unmarshal(b, &s) != nil || s.Properties["roles"] == nil || len(s.Defs.OIDCClient.OneOf) == 0 {
		return false
	}
	for _, kind := range s.Defs.OIDCClient.OneOf {
		if kind.Properties["groups"] == nil {
			return false
		}
	}
	return true
}

// schemaHasRoles reports whether the platform schema defines top-level roles: the key that makes the platform create
// the directory groups <tenant>-<role>, which every directory source reads.
func schemaHasRoles() bool {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	return json.Unmarshal(vendoredSchema(), &s) == nil && s.Properties["roles"] != nil
}

// schemaHasLDAP reports whether the platform schema defines a top-level ldap: the key that gives the tenant's API a
// read-only account in the platform's directory.
func schemaHasLDAP() bool {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	return json.Unmarshal(vendoredSchema(), &s) == nil && s.Properties["ldap"] != nil
}

func vendoredSchema() []byte {
	edgeSchema.Lock()
	defer edgeSchema.Unlock()
	return edgeSchema.json
}

// ValidateManifest checks a manifest against the edge platform's schema, vendored in edgeschema/.
func ValidateManifest(manifest []byte) error {
	sch, err := manifestSchema()
	if err != nil {
		return fmt.Errorf("scaffold: manifest schema: %w", err)
	}
	var v any
	if err := yaml.Unmarshal(manifest, &v); err != nil {
		return fmt.Errorf("%s: %w", ManifestFile, err)
	}
	// Through JSON, so the validator sees JSON types only.
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%s: %w", ManifestFile, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%s: %w", ManifestFile, err)
	}
	if err := sch.Validate(doc); err != nil {
		return fmt.Errorf("%s: %w", ManifestFile, err)
	}
	if problems := edgeManifestProblems(v); len(problems) > 0 {
		return fmt.Errorf("%s: the edge platform would refuse it:\n  %s", ManifestFile, strings.Join(problems, "\n  "))
	}
	return nil
}

// CheckManifest validates the repository's edge-tenant.yml and that it names the tenant of nodekit.yaml.
func CheckManifest(dir string) error {
	cfg, err := readConfig(dir)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return fmt.Errorf("scaffold: %w", err)
	}
	if err := ValidateManifest(b); err != nil {
		return err
	}
	var m struct {
		Name string `yaml:"name"`
	}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return err
	}
	if m.Name != cfg.Name {
		return fmt.Errorf("%s: name %q is not %s's %q", ManifestFile, m.Name, ConfigFile, cfg.Name)
	}
	problems, err := manifestProblems(dir, cfg)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}

// partManifest returns the entries part needs in edge-tenant.yml, or nil when it needs none.
func partManifest(cfg Config, part string) ([]byte, error) {
	partsMu.RLock()
	p, ok := parts[part]
	partsMu.RUnlock()
	if !ok || p.Manifest == nil {
		return nil, nil
	}
	return p.Manifest(cfg)
}

// manifestProblems names each entry a configured part needs that edge-tenant.yml lacks.
func manifestProblems(dir string, cfg Config) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return []string{ManifestFile + ": " + err.Error()}, nil
	}
	var have any
	if err := yaml.Unmarshal(b, &have); err != nil {
		return []string{ManifestFile + ": " + err.Error()}, nil
	}
	var problems []string
	for _, part := range cfg.Parts {
		lacking, _, err := lacks(cfg, part, have)
		if err != nil {
			return nil, err
		}
		for _, m := range lacking {
			problems = append(problems, fmt.Sprintf("%s: part %s needs %s", ManifestFile, part, m))
		}
	}
	return problems, nil
}

// partProblems returns the entries part needs that edge-tenant.yml lacks, and the part's whole snippet.
func partProblems(dir string, cfg Config, part string) ([]string, []byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, nil, fmt.Errorf("scaffold: %w", err)
	}
	var have any
	if err := yaml.Unmarshal(b, &have); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ManifestFile, err)
	}
	return lacks(cfg, part, have)
}

func lacks(cfg Config, part string, have any) ([]string, []byte, error) {
	snippet, err := partManifest(cfg, part)
	if err != nil || len(bytes.TrimSpace(snippet)) == 0 {
		return nil, nil, err
	}
	var want any
	if err := yaml.Unmarshal(snippet, &want); err != nil {
		return nil, nil, fmt.Errorf("scaffold: part %s's manifest entries: %w", part, err)
	}
	return missing(want, have, ""), snippet, nil
}

// missing describes what of want is not in have: a map needs each of want's keys, a list needs an
// element holding each of want's elements, and a scalar must be equal.
func missing(want, have any, at string) []string {
	switch w := want.(type) {
	case map[string]any:
		h, _ := have.(map[string]any)
		var out []string
		for _, k := range slices.Sorted(maps.Keys(w)) {
			p := k
			if at != "" {
				p = at + "." + k
			}
			out = append(out, missing(w[k], h[k], p)...)
		}
		return out
	case []any:
		h, _ := have.([]any)
		var out []string
		for _, we := range w {
			if !slices.ContainsFunc(h, func(he any) bool { return len(missing(we, he, at)) == 0 }) {
				b, _ := json.Marshal(we)
				out = append(out, fmt.Sprintf("%s: an entry %s", at, b))
			}
		}
		return out
	default:
		if !reflect.DeepEqual(want, have) {
			return []string{fmt.Sprintf("%s = %v", at, want)}
		}
		return nil
	}
}
