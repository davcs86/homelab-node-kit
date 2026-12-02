package mcp

import (
	"encoding/json"
	"os"
	"testing"
)

// TestIssuerRuleMatchesTheSharedFixture: MCP_OAUTH_ISSUER follows testdata/issuers.json, as OIDC_ISSUER does in
// @hom3lab/node-kit-server, so the two rules agree on every entry.
func TestIssuerRuleMatchesTheSharedFixture(t *testing.T) {
	b, err := os.ReadFile("../../testdata/issuers.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Accepted []string `json:"accepted"`
		Refused  []struct {
			Case, Issuer string
		} `json:"refused"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Accepted) == 0 || len(f.Refused) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	for _, iss := range f.Accepted {
		if err := checkIssuer(iss); err != nil {
			t.Errorf("%q refused: %v", iss, err)
		}
	}
	for _, c := range f.Refused {
		if checkIssuer(c.Issuer) == nil {
			t.Errorf("%s: %q accepted", c.Case, c.Issuer)
		}
	}
}
