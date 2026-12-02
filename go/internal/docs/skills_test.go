// Package docs checks the kit's agent skills.
package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	fenceOpen  = regexp.MustCompile("^\\s*```[A-Za-z0-9_-]*\\s*$")
	fenceClose = regexp.MustCompile("^\\s*```\\s*$")
)

// Every code fence in skills/*/*.md opens and closes on a line of its own.
func TestSkillFencesAreBalanced(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "skills", "*", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no skills found")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for i, line := range strings.Split(string(b), "\n") {
			switch {
			case !strings.Contains(line, "```"):
			case open > 0 && fenceClose.MatchString(line):
				open = 0
			case open == 0 && fenceOpen.MatchString(line):
				open = i + 1
			default:
				t.Errorf("%s:%d: a fence must stand on a line of its own: %q", f, i+1, line)
			}
		}
		if open > 0 {
			t.Errorf("%s:%d: the fence opened here never closes", f, open)
		}
	}
}

// The README and the configure-identity skill say how an MCP-first person gets an account at the platform's provider.
func TestDocsSayHowAnMCPFirstPersonGetsAnAccount(t *testing.T) {
	for file, phrases := range map[string][]string{
		filepath.Join("..", "..", "..", "README.md"): {
			"MCP never creates an account", "signs in once\nthrough the web app", "provisions on first MCP\nuse",
		},
		filepath.Join("..", "..", "..", "skills", "configure-identity", "SKILL.md"): {
			"MCP\n  never creates an account", "signs in once through the web app", "provisions on first MCP use",
		},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(string(b)), " ")
		for _, p := range phrases {
			if !strings.Contains(text, strings.Join(strings.Fields(p), " ")) {
				t.Errorf("%s does not say %q", file, p)
			}
		}
	}
}
