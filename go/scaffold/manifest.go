package scaffold

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

//go:embed edgeschema/tenant-manifest.schema.json
var manifestSchemaJSON []byte

const manifestSchemaURL = "tenant-manifest.schema.json"

var manifestSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(manifestSchemaJSON))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(manifestSchemaURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(manifestSchemaURL)
})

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
	return nil
}
