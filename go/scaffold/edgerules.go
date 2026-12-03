package scaffold

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// edgeRulesCommit is the homelab-edge commit at which everything in this file was read from scripts/tenant_model.py
// and roles/stack/templates/compose.yml.j2; edgeschema/SOURCE must record the same one (a test holds them equal).
const edgeRulesCommit = "09ce0ce"

// edgeSchemaSHA256 is the SHA-256 of edgeschema/tenant-manifest.schema.json as vendored at edgeRulesCommit.
const edgeSchemaSHA256 = "fa77762f86ea4144a8450da81ca9998d00c4f15667650bddb8b2ef78b2b3e620"

// edgeReservedNames are the names _check_names refuses a tenant: the core's Compose project, its services and its
// networks (compose.yml.j2; default is the one Compose adds), each with what holds it.
var edgeReservedNames = map[string]string{
	"edge":      "the core's Compose project",
	"headscale": "a core service", "caddy": "a core service", "gatus": "a core service", "ntfy": "a core service",
	"lldap": "a core service", "authelia": "a core service and a core network",
	"default": "a core network",
}

// edgeYAMLWords are the names matching the tenant-name pattern that YAML 1.1 (PyYAML, Ansible) does not read back as
// strings; the edge writes a tenant's name bare (_bare_yaml_problem).
var edgeYAMLWords = []string{"null", "true", "false", "yes", "no", "on", "off"}

// With ldap: true the edge sets these on the service keyed edgeLDAPService and mounts the directory's CA at
// edgeLDAPCAPath; a manifest setting one itself is refused (LDAP_SERVICE, LDAP_ENV, LDAP_CA_PATH).
const (
	edgeLDAPService = "api"
	edgeLDAPCAPath  = "/etc/ssl/ldap-ca.pem"
)

var edgeLDAPEnv = []string{"LDAP_URL", "LDAP_BASE_DN", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD", "LDAP_CA_FILE"}

// edgeMaxPatternLength is MAX_PATTERN_LENGTH: the longest pattern a manifest may declare.
const edgeMaxPatternLength = 256

// edgeNameProblem says why the edge would refuse a tenant named name, or "".
func edgeNameProblem(name string) string {
	if held, ok := edgeReservedNames[name]; ok {
		return fmt.Sprintf("name %q is reserved by the edge platform: it is %s", name, held)
	}
	if slices.Contains(edgeYAMLWords, name) {
		return fmt.Sprintf("name %q is refused by the edge platform: YAML does not read it back as a string where it is written bare", name)
	}
	return ""
}

var (
	inlineFlags = regexp.MustCompile(`\(\?[aiLmsux-]+[:)]`)
	// The edge counts any decimal digit in a quantifier (Python's \d); one outside ASCII is refused here outright.
	foreignCount = regexp.MustCompile(`\{[\p{Nd},]*[^\x00-\x7F][\p{Nd},]*\}`)
)

// patternProblem says why the edge would refuse a pattern by its shape, or "". These are only the edge's early rules:
// its guarantee is the one-second limit on each match, which only the edge applies.
func patternProblem(pattern string) string {
	switch {
	case foreignCount.MatchString(pattern):
		return "a quantifier counts with digits outside 0-9"
	case len([]rune(pattern)) > edgeMaxPatternLength:
		return fmt.Sprintf("is longer than %d characters", edgeMaxPatternLength)
	case strings.Contains(pattern, "{,") || inlineFlags.MatchString(pattern):
		return "`{,` and inline flags read differently in ECMA-262 and on the edge"
	case repeatedGroupRepeats([]rune(pattern)):
		return "a repeated group holds an alternation or a variably counted atom (exponential backtracking)"
	}
	return ""
}

var quantifier = regexp.MustCompile(`^\{(\d+)(,(\d*))?\}`)

// quantifierAt reports, for a quantifier at p[i], whether it can match more than once and whether its count varies.
func quantifierAt(p []rune, i int) (repeats, varies bool) {
	if i >= len(p) {
		return false, false
	}
	switch p[i] {
	case '*', '+':
		return true, true
	case '?':
		return false, true
	}
	m := quantifier.FindStringSubmatch(string(p[i:]))
	if m == nil {
		return false, false
	}
	low, _ := strconv.Atoi(m[1])
	switch {
	case m[2] == "":
		return low > 1, false
	case m[3] == "":
		return true, true
	}
	high, _ := strconv.Atoi(m[3])
	return high > 1, high > low
}

// repeatedGroupRepeats follows the edge's _repeated_group_repeats step for step.
func repeatedGroupRepeats(p []rune) bool {
	stack, inClass := []bool{false}, false
	startsWith := func(i int, s string) bool { return strings.HasPrefix(string(p[i:]), s) }
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			i++
		case inClass:
			inClass = c != ']'
		case c == '[':
			// ECMA-262's empty class ends at once.
			if inClass = !startsWith(i, "[]"); !inClass {
				i++
			}
		case c == '(':
			stack = append(stack, false)
			if startsWith(i, "(?") {
				i += 2
			}
		case c == ')' && len(stack) > 1:
			inner := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			repeats, varies := quantifierAt(p, i+1)
			if inner && repeats {
				return true
			}
			stack[len(stack)-1] = stack[len(stack)-1] || inner || varies
		default:
			if _, varies := quantifierAt(p, i); c == '|' || varies {
				stack[len(stack)-1] = true
			}
		}
	}
	return false
}

// edgeManifestProblems names what the edge's model would refuse in a manifest beyond its schema, as far as the manifest
// alone shows: a declared pattern outside the bounds, and, with ldap: true, anything the platform provides itself.
func edgeManifestProblems(manifest any) []string {
	var problems []string
	var patterns func(v any, at string)
	patterns = func(v any, at string) {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(x) {
				if s, ok := x[k].(string); ok && k == "pattern" {
					if problem := patternProblem(s); problem != "" {
						problems = append(problems, fmt.Sprintf("%s.pattern: %s", strings.TrimPrefix(at, "."), problem))
					}
					continue
				}
				patterns(x[k], at+"."+k)
			}
		case []any:
			for i, child := range x {
				patterns(child, fmt.Sprintf("%s[%d]", at, i))
			}
		}
	}
	patterns(manifest, "")
	m, _ := manifest.(map[string]any)
	if m["ldap"] != true {
		return problems
	}
	services, _ := m["services"].(map[string]any)
	api, ok := services[edgeLDAPService].(map[string]any)
	if _, profiled := api["profile"]; !ok || profiled {
		return append(problems, fmt.Sprintf("ldap: the manifest has no started service %s, the one the platform gives the directory's settings",
			edgeLDAPService))
	}
	env, _ := api["env"].(map[string]any)
	for _, name := range edgeLDAPEnv {
		if _, set := env[name]; set {
			problems = append(problems, fmt.Sprintf("services.%s.env.%s is the platform's with ldap: true; remove it", edgeLDAPService, name))
		}
	}
	files, _ := api["files"].([]any)
	for _, f := range files {
		file, _ := f.(map[string]any)
		if p, _ := file["path"].(string); p == edgeLDAPCAPath || path.Base(p) == path.Base(edgeLDAPCAPath) {
			problems = append(problems, fmt.Sprintf("services.%s.files: %s is the platform's with ldap: true; remove it", edgeLDAPService, p))
		}
	}
	return problems
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
