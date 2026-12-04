package scaffold

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// crossProduct parses CrossProduct's output, leaving out the parts the tests register.
func crossProduct(t *testing.T) []Config {
	t.Helper()
	docs, err := CrossProduct(testParts)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]Config, 0, len(docs))
	for _, b := range docs {
		cfg, err := ParseConfig(b)
		if err != nil {
			t.Fatalf("a cross-product configuration is refused: %v\n%s", err, b)
		}
		out = append(out, cfg)
	}
	return out
}

// choiceKey identifies a configuration by its choices; external_accounts counts only with a directory source.
func choiceKey(c Config) string {
	accounts := ""
	if c.hasDirectorySource() {
		accounts = cmp.Or(c.ExternalAccounts, "provision")
	}
	parts, identity := slices.Sorted(slices.Values(c.Parts)), slices.Sorted(slices.Values(c.Identity))
	return fmt.Sprintf("%v %s %v %t %s %s %s", parts, c.Store, identity, c.ACL.ResourceGrants, c.ServiceAuth, c.Exposure, accounts)
}

// The full cross product (spec 6.12) is every distinct valid choice set; the covering set is part of it. Run with -v
// for its size: the release's cross-product gate needs that many configurations.
func TestCrossProduct(t *testing.T) {
	all := map[string]bool{}
	for _, c := range crossProduct(t) {
		key := choiceKey(c)
		if all[key] {
			t.Fatalf("the cross product lists %s twice", key)
		}
		all[key] = true
	}
	for name, b := range coveringSet(t) {
		cfg, err := ParseConfig(b)
		if err != nil {
			t.Fatal(err)
		}
		if !all[choiceKey(cfg)] {
			t.Errorf("covering configuration %s is not in the cross product", name)
		}
	}
	t.Logf("the full cross product of nodekit.yaml choices is %d configurations", len(all))
}

// The release gate generates one tenant per document, by index: the order must not change between two calls.
func TestCrossProductIsOrderedAndComplete(t *testing.T) {
	first, err := CrossProduct(testParts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CrossProduct(testParts)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("two calls gave %d and %d documents", len(first), len(second))
	}
	seen := map[string]bool{}
	for i := range first {
		if string(first[i]) != string(second[i]) {
			t.Fatalf("document %d differs between two calls", i)
		}
		if seen[string(first[i])] {
			t.Fatalf("document %d is listed twice", i)
		}
		seen[string(first[i])] = true
	}
	for _, b := range first {
		if strings.Contains(string(b), "testpart") || strings.Contains(string(b), "otherpart") {
			t.Fatalf("a test-only part is in the cross product:\n%s", b)
		}
	}
}
