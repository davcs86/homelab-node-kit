package scaffold

import (
	"fmt"
	"slices"
	"strings"
)

// CrossProduct returns, in a fixed order, the nodekit.yaml of every distinct valid choice set this kit generates
// (spec 6.12), leaving out the parts named in skipParts. external_accounts counts only with a directory source
// (sso or ldap), the only sources it governs. The release gate generates one tenant per document, by index.
func CrossProduct(skipParts []string) ([][]byte, error) {
	var optional []string
	for _, p := range AvailableParts() {
		if p != "api" && !slices.Contains(skipParts, p) {
			optional = append(optional, p)
		}
	}
	var out [][]byte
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
								doc := fmt.Sprintf("kit: v0.0.0\nname: reports\nrepository: github.com/example/reports\n"+
									"image: {registry: ghcr.io/example}\nparts: [%s]\nstore: %s\nidentity: [%s]\n"+
									"acl: {resource_grants: %t}\nservice_auth: %s\nexposure: %s\n",
									strings.Join(append([]string{"api"}, parts...), ", "), store, strings.Join(identity, ", "), grants, auth, exposure)
								if a != "" {
									doc += "external_accounts: " + a + "\n"
								}
								if _, err := ParseConfig([]byte(doc)); err != nil {
									return nil, fmt.Errorf("a cross-product configuration is refused: %w\n%s", err, doc)
								}
								out = append(out, []byte(doc))
							}
						}
					}
				}
			}
		}
	}
	return out, nil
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
