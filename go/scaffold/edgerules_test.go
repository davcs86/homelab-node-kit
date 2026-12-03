package scaffold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestEdgeRulesWereConfirmedAtTheVendoredCommit: the names and rules copied from the edge's model (edgerules.go) hold
// for one edge commit; vendoring another schema fails here until they are read again there and the commit moved.
func TestEdgeRulesWereConfirmedAtTheVendoredCommit(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("edgeschema", "SOURCE"))
	if err != nil || !strings.Contains(string(source), "at commit "+edgeRulesCommit+".") {
		t.Fatalf("edgeschema/SOURCE does not record commit %s (%v): re-read scripts/tenant_model.py and "+
			"roles/stack/templates/compose.yml.j2 at the new commit, update edgerules.go, then edgeRulesCommit", edgeRulesCommit, err)
	}
	// The file itself, not only what SOURCE says of it.
	if sum := sha256.Sum256(vendoredSchemaJSON); hex.EncodeToString(sum[:]) != edgeSchemaSHA256 {
		t.Fatalf("the vendored schema's SHA-256 is %x, not the one confirmed at %s: re-read the edge's model, then update "+
			"edgeSchemaSHA256 and edgeRulesCommit", sum, edgeRulesCommit)
	}
}

func TestTenantNamesTheEdgeReservesAreRefused(t *testing.T) {
	for _, name := range []string{"edge", "headscale", "caddy", "gatus", "ntfy", "lldap", "authelia", "default",
		"null", "true", "false", "yes", "no", "on", "off"} {
		// Quoted, so this file's own YAML reads the word as a name.
		_, err := ParseConfig([]byte(strings.Replace(baseConfig, "name: reports", `name: "`+name+`"`, 1)))
		if err == nil || !strings.Contains(err.Error(), "the edge platform") {
			t.Errorf("name %s: err %v, want a refusal naming the edge's rule", name, err)
		}
	}
	for _, name := range []string{"edges", "nullable", "on-call", "reports"} {
		if _, err := ParseConfig([]byte(strings.Replace(baseConfig, "name: reports", "name: "+name, 1))); err != nil {
			t.Errorf("name %s: %v", name, err)
		}
	}
}

func TestPatternsTheEdgeRefuses(t *testing.T) {
	refused := []string{`(a+)+`, `(aa?)+`, `(a|aa)*`, `^([a-z0-9-]+\.)+[a-z]+$`, `^[0-9]{1,3}(\.[0-9]{1,3}){3}$`, `a{,3}`,
		`(?i)abc`, `(?i:abc)`, strings.Repeat("a", 257), `((a*)b){2}`, `(?:a|b)+`,
		// Python's \d counts any decimal digit in a quantifier; the kit refuses such a quantifier outright.
		"(a+){\u0662}", "(a|b){\u0663,}", "(a?){\uff12,\uff13}", "(a+){1,\u0969}", "a{\u0662}"}
	for _, p := range refused {
		if patternProblem(p) == "" {
			t.Errorf("%q passes", p)
		}
	}
	accepted := []string{`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`, `^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`, `^(ab){3}$`,
		`[(|+*]+`, `\(a+\)+`, `(a|b)?`, `[]a`, strings.Repeat("a", 256), "^[\u0660-\u0669]{2}$", "(\u00e9t\u00e9){2}"}
	for _, p := range accepted {
		if problem := patternProblem(p); problem != "" {
			t.Errorf("%q: %s", p, problem)
		}
	}
}

// walk calls visit with the path and value of every scalar and map key's value in v.
func walk(v any, at string, visit func(at, key string, value any)) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			visit(at, k, child)
			walk(child, at+"."+k, visit)
		}
	case []any:
		for _, child := range x {
			walk(child, at, visit)
		}
	}
}

// TestGeneratedPathsAndPatternsFollowTheEdge: every covering configuration's manifest validates, and each path and
// pattern in it satisfies the edge's url_path, path_matcher and bounded-pattern rules, read from the vendored schema.
func TestGeneratedPathsAndPatternsFollowTheEdge(t *testing.T) {
	var schema struct {
		Defs map[string]struct {
			Pattern string `json:"pattern"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(vendoredSchemaJSON, &schema); err != nil {
		t.Fatal(err)
	}
	urlPath, matcher := schema.Defs["url_path"].Pattern, schema.Defs["path_matcher"].Pattern
	if urlPath == "" || matcher == "" {
		t.Fatalf("the vendored schema defines url_path %q and path_matcher %q", urlPath, matcher)
	}
	urlRE, matcherRE := regexp.MustCompile(urlPath), regexp.MustCompile(matcher)
	for name, config := range coveringSet(t) {
		files := rendered(t, string(config))
		if err := ValidateManifest(files[ManifestFile]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		paths := 0
		walk(mustYAML(t, files[ManifestFile]), "", func(at, key string, value any) {
			switch s, isString := value.(string); {
			case (key == "path" || key == "redirect_path") && isString && !strings.Contains(at, ".files"):
				paths++
				if !urlRE.MatchString(s) {
					t.Errorf("%s: %s.%s %q is not a url_path (%s)", name, at, key, s, urlPath)
				}
			case key == "paths":
				for _, p := range value.([]any) {
					paths++
					if !matcherRE.MatchString(p.(string)) {
						t.Errorf("%s: %s.paths %q is not a path_matcher (%s)", name, at, p, matcher)
					}
				}
			case key == "pattern" && isString:
				if problem := patternProblem(s); problem != "" {
					t.Errorf("%s: %s.pattern %q: %s", name, at, s, problem)
				}
			}
		})
		var m struct {
			Parts []string `yaml:"parts"`
		}
		if err := yaml.Unmarshal(config, &m); err != nil {
			t.Fatal(err)
		}
		if len(m.Parts) > 1 && paths == 0 {
			t.Errorf("%s: no path found in a manifest with routes: the walk misses them", name)
		}
	}
}

// TestCheckRefusesWhatTheEdgeOwnsForLDAP: a tenant's own manifest may not set the directory's five settings or mount
// the CA: the platform does; and an unbounded pattern it adds is named.
func TestCheckRefusesWhatTheEdgeOwnsForLDAP(t *testing.T) {
	manifest := string(rendered(t, ldapConfigs["ldap only"])[ManifestFile])
	if err := ValidateManifest([]byte(manifest)); err != nil {
		t.Fatal(err)
	}
	withEnv := strings.Replace(manifest, "      INTERNAL_API_TOKEN: \"${secret.internal_api_token}\"\n",
		"      INTERNAL_API_TOKEN: \"${secret.internal_api_token}\"\n      LDAP_URL: \"ldaps://elsewhere:636\"\n", 1)
	if withEnv == manifest {
		t.Fatal("the manifest has no api env to add to")
	}
	if err := ValidateManifest([]byte(withEnv)); err == nil || !strings.Contains(err.Error(), "LDAP_URL") {
		t.Errorf("env LDAP_URL: err %v", err)
	}
	withFile := strings.Replace(manifest, "    volumes: {data: /data}\n",
		"    volumes: {data: /data}\n    files:\n      - {path: /etc/ssl/ldap-ca.pem, secret: internal_api_token, uid: 10001, mode: \"0444\"}\n", 1)
	if withFile == manifest {
		t.Fatal("the manifest has no api volumes line to add after")
	}
	if err := ValidateManifest([]byte(withFile)); err == nil || !strings.Contains(err.Error(), "ldap-ca.pem") {
		t.Errorf("the CA mount: err %v", err)
	}
	withPattern := strings.Replace(manifest, "secrets:\n", "settings:\n  host: {type: string, pattern: \"^([a-z]+\\\\.)+[a-z]+$\", default: a.b}\nsecrets:\n", 1)
	if err := ValidateManifest([]byte(withPattern)); err == nil || !strings.Contains(err.Error(), "settings.host.pattern") {
		t.Errorf("an unbounded pattern: err %v", err)
	}
}
