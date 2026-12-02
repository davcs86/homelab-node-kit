package session

import (
	"encoding/json"
	"os"
	"testing"
)

// TestTokenFormatFixture holds wellFormed to the fixture the UI server's cookie check is held to as well.
func TestTokenFormatFixture(t *testing.T) {
	b, err := os.ReadFile("../../testdata/session-tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Valid   []string `json:"valid"`
		Invalid []struct {
			Case  string `json:"case"`
			Token string `json:"token"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Valid) == 0 || len(fixture.Invalid) == 0 {
		t.Fatal("the fixture lists no tokens")
	}
	for _, token := range fixture.Valid {
		if !wellFormed(token) {
			t.Errorf("%q is a valid token, wellFormed refused it", token)
		}
	}
	for _, c := range fixture.Invalid {
		if wellFormed(c.Token) {
			t.Errorf("%s: %q is not a token, wellFormed accepted it", c.Case, c.Token)
		}
	}
	token, _, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if !wellFormed(token) || len(token) != 43 {
		t.Errorf("newToken made %q, which the fixture's format does not describe", token)
	}
}
