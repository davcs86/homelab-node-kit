package scaffold

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// crossProduct returns every distinct valid nodekit.yaml choice set this kit generates: external_accounts counts only
// with a directory source (sso or ldap), the only sources it governs.
func crossProduct(t *testing.T) []Config {
	t.Helper()
	var optional []string
	for _, p := range AvailableParts() {
		if p != "api" && !slices.Contains(testParts, p) {
			optional = append(optional, p)
		}
	}
	var out []Config
	for _, parts := range subsets(optional) {
		for _, identity := range subsets(AvailableIdentitySources)[1:] {
			for _, store := range AvailableStores {
				for _, grants := range []bool{false, true} {
					for _, auth := range serviceAuths {
						for _, exposure := range exposures {
							accounts := []string{""}
							if (Config{Identity: identity}).hasDirectorySource() {
								accounts = ExternalAccountChoices
							}
							for _, a := range accounts {
								yaml := fmt.Sprintf("kit: v0.0.0\nname: reports\nrepository: github.com/example/reports\n"+
									"image: {registry: ghcr.io/example}\nparts: [%s]\nstore: %s\nidentity: [%s]\n"+
									"acl: {resource_grants: %t}\nservice_auth: %s\nexposure: %s\n",
									strings.Join(append([]string{"api"}, parts...), ", "), store, strings.Join(identity, ", "), grants, auth, exposure)
								if a != "" {
									yaml += "external_accounts: " + a + "\n"
								}
								cfg, err := ParseConfig([]byte(yaml))
								if err != nil {
									t.Fatalf("a cross-product configuration is refused: %v\n%s", err, yaml)
								}
								out = append(out, cfg)
							}
						}
					}
				}
			}
		}
	}
	return out
}

// subsets returns every subset of values in order, the empty one first.
func subsets(values []string) [][]string {
	out := [][]string{{}}
	for _, v := range values {
		for _, s := range out {
			out = append(out, append(slices.Clone(s), v))
		}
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
