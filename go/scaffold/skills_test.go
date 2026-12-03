package scaffold

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/davcs86/homelab-node-kit/go/admincli"
	"github.com/davcs86/homelab-node-kit/go/app"
)

// skillNames are the skills spec 6.11 ships with the kit.
var skillNames = []string{
	"setup-tenant", "add-rpc", "add-role-or-permission", "add-migration", "add-mcp-tool",
	"add-screen", "add-part", "configure-identity", "edge-manifest", "release",
}

// skills returns each skill's SKILL.md by name; skills/ holds exactly the skills of spec 6.11.
func skills(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join(kitPath, "..", "skills")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if !slices.Contains(skillNames, e.Name()) {
			t.Errorf("skills/%s is not a skill of spec 6.11", e.Name())
		}
	}
	for _, name := range skillNames {
		b, err := os.ReadFile(filepath.Join(root, name, "SKILL.md"))
		if err != nil {
			t.Errorf("skill %s: %v", name, err)
			continue
		}
		out[name] = string(b)
	}
	return out
}

// sections returns the body under each "## " heading.
func sections(text string) map[string]string {
	out := map[string]string{}
	heading, fence := "", false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fence = !fence
		}
		if !fence && strings.HasPrefix(line, "## ") {
			heading = strings.TrimSpace(strings.TrimPrefix(line, "## "))
			out[heading] = ""
			continue
		}
		if heading != "" {
			out[heading] += line + "\n"
		}
	}
	return out
}

// Each skill says when to use it (its description), the commands to run (Steps) and the check that proves the work
// (Check, with at least one command).
func TestEverySkillExistsWithItsSections(t *testing.T) {
	for name, text := range skills(t) {
		front, ok := strings.CutPrefix(text, "---\n")
		front, _, closed := strings.Cut(front, "\n---\n")
		if !ok || !closed {
			t.Errorf("%s: SKILL.md does not open with a front matter block", name)
			continue
		}
		var meta struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
		}
		if err := yaml.Unmarshal([]byte(front), &meta); err != nil {
			t.Errorf("%s: front matter: %v", name, err)
		}
		if meta.Name != name {
			t.Errorf("%s: front matter names %q", name, meta.Name)
		}
		if !strings.Contains(meta.Description, "Use when") {
			t.Errorf("%s: the description does not say when to use it (\"Use when ...\")", name)
		}
		s := sections(text)
		for _, want := range []string{"Steps", "Check"} {
			if _, ok := s[want]; !ok {
				t.Errorf("%s: no \"## %s\" section", name, want)
			}
		}
		if cmds, _ := skillCommands(s["Check"]); len(cmds) == 0 {
			t.Errorf("%s: \"## Check\" has no command in a sh block", name)
		}
	}
}

var (
	inlineCode = regexp.MustCompile("`([^`]+)`")
	shellSplit = regexp.MustCompile(`\s*(?:&&|\|\||;|\|)\s*`)
	envPrefix  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=`)
	tenantBin  = regexp.MustCompile(`^<[a-z-]+>-api$`)
	scriptPath = regexp.MustCompile(`^(?:\./)?scripts/`)
	flagName   = regexp.MustCompile(`(?m)^\s+-([a-z][a-z-]*)`)
	adminFlag  = regexp.MustCompile(`--([a-z][a-z-]*)`)
	toolLine   = regexp.MustCompile(`(?m)^tool\s+(\S+)$`)
	literalURL = regexp.MustCompile(`[a-z]+://[A-Za-z0-9]`)
)

// skillCommands returns the lines of the sh blocks in text (each must resolve) and its inline code spans (each
// resolves when it starts with a program a skill may cite).
func skillCommands(text string) (block, inline []string) {
	var prose strings.Builder
	shell, inFence, pending := false, false, ""
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			lang := strings.TrimPrefix(trimmed, "```")
			shell = inFence && (lang == "sh" || lang == "bash" || lang == "shell")
			continue
		}
		switch {
		case !inFence:
			prose.WriteString(line + "\n")
		case shell:
			if c, more := strings.CutSuffix(trimmed, "\\"); more {
				pending += c + " "
				continue
			}
			trimmed = pending + trimmed
			pending = ""
			if i := strings.Index(trimmed, " #"); i >= 0 {
				trimmed = trimmed[:i]
			}
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				block = append(block, strings.Join(strings.Fields(trimmed), " "))
			}
		}
	}
	for _, m := range inlineCode.FindAllStringSubmatch(prose.String(), -1) {
		inline = append(inline, strings.Join(strings.Fields(m[1]), " "))
	}
	return block, inline
}

// commandResolver knows what a generated repository and the real nodekit and admin CLIs accept.
type commandResolver struct {
	nodekit     map[string][]string // subcommand: its flags
	admin       map[string][]string // verb: its flags
	apiCommands []string            // the generated API's subcommands
	tools       []string            // go.mod's tool names
	ci          string              // the generated CI workflows, for go run targets
	paths       map[string]bool     // files and directories of the generated repositories
	pnpmScripts map[string]bool
}

func newCommandResolver(t *testing.T) commandResolver {
	t.Helper()
	r := commandResolver{nodekit: map[string][]string{}, admin: map[string][]string{}, paths: map[string]bool{}, pnpmScripts: map[string]bool{}}
	bin := filepath.Join(t.TempDir(), "nodekit")
	build := exec.Command("go", "build", "-o", bin, "./cmd/nodekit")
	build.Dir = kitPath
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build nodekit: %v\n%s", err, out)
	}
	usage, _ := exec.Command(bin).CombinedOutput()
	for _, line := range strings.Split(string(usage), "\n") {
		f := strings.Fields(line)
		if !strings.HasPrefix(line, "  ") || len(f) == 0 {
			continue
		}
		out, _ := exec.Command(bin, f[0], "-h").CombinedOutput()
		if !strings.Contains(string(out), "Usage of nodekit "+f[0]+":") {
			t.Fatalf("nodekit %s -h does not print its flags:\n%s", f[0], out)
		}
		r.nodekit[f[0]] = []string{}
		for _, m := range flagName.FindAllStringSubmatch(string(out), -1) {
			r.nodekit[f[0]] = append(r.nodekit[f[0]], m[1])
		}
	}
	if len(r.nodekit) == 0 {
		t.Fatalf("nodekit printed no subcommands:\n%s", usage)
	}
	var stderr bytes.Buffer
	_ = admincli.Run(context.Background(), admincli.Env{Stderr: &stderr}, nil)
	for _, line := range strings.Split(stderr.String(), "\n") {
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		f := strings.Fields(line)
		verb := f[0]
		if verb == "token" {
			verb += " " + f[1]
		}
		r.admin[verb] = []string{}
		for _, m := range adminFlag.FindAllStringSubmatch(line, -1) {
			r.admin[verb] = append(r.admin[verb], m[1])
		}
	}
	if len(r.admin) == 0 {
		t.Fatalf("admin printed no verbs:\n%s", stderr.String())
	}
	// With no arguments the API's entry point returns its usage: "usage: serve | admin <verb> | migrate".
	usageErr := app.Run(context.Background(), app.Spec{Stdout: io.Discard})
	if usageErr == nil {
		t.Fatal("the API's entry point ran with no subcommand")
	}
	for _, alt := range strings.Split(strings.TrimPrefix(usageErr.Error(), "usage:"), "|") {
		if f := strings.Fields(alt); len(f) > 0 {
			r.apiCommands = append(r.apiCommands, f[0])
		}
	}
	for _, dir := range generatedRepos(t) {
		for p, e := range snapshot(t, dir) {
			p = filepath.ToSlash(p)
			for d := p; d != "."; d = path.Dir(d) {
				r.paths[d] = true
			}
			switch p {
			case "go.mod":
				for _, m := range toolLine.FindAllStringSubmatch(e.data, -1) {
					if name := path.Base(m[1]); !slices.Contains(r.tools, name) {
						r.tools = append(r.tools, name)
					}
				}
			case ".github/workflows/ci.yml":
				r.ci += e.data
			case "ui/package.json":
				var pkg struct {
					Scripts map[string]string `json:"scripts"`
				}
				if err := json.Unmarshal([]byte(e.data), &pkg); err != nil {
					t.Fatal(err)
				}
				for s := range pkg.Scripts {
					r.pnpmScripts[s] = true
				}
			}
		}
	}
	return r
}

// resolve reports whether cmd starts with a program a skill may cite and, if so, whether every part of it resolves.
func (r commandResolver) resolve(cmd string) (bool, error) {
	cited := false
	for i, part := range shellSplit.Split(cmd, -1) {
		words := strings.Fields(part)
		for len(words) > 0 && envPrefix.MatchString(words[0]) {
			words = words[1:]
		}
		if len(words) == 0 && i == 0 {
			return false, nil // a setting, such as AUTH_MODE=oidc
		}
		if len(words) == 0 {
			return true, fmt.Errorf("empty command in %q", cmd)
		}
		known, err := r.program(words)
		if i == 0 {
			cited = known
		}
		if !cited {
			return false, nil
		}
		if !known {
			return true, fmt.Errorf("%q: no resolver for %s", cmd, words[0])
		}
		if err != nil {
			return true, fmt.Errorf("%q: %w", cmd, err)
		}
	}
	return cited, nil
}

func (r commandResolver) program(w []string) (bool, error) {
	switch {
	case w[0] == "nodekit":
		return true, r.nodekitArgs(w[1:])
	case w[0] == "go":
		return true, r.goArgs(w[1:])
	case w[0] == "gofmt":
		if !strings.Contains(r.ci, "gofmt") {
			return true, errors.New("the generated CI does not run gofmt")
		}
		return true, nil
	case w[0] == "pnpm":
		return true, r.pnpmArgs(w[1:])
	case w[0] == "cd":
		if len(w) != 2 || !r.path(w[1]) {
			return true, fmt.Errorf("cd: no directory %v in a generated repository", w[1:])
		}
		return true, nil
	case w[0] == "admin":
		return true, r.adminArgs(w[1:])
	case tenantBin.MatchString(w[0]):
		if len(w) > 1 && w[1] == "admin" {
			return true, r.adminArgs(w[2:])
		}
		if len(w) > 2 || len(w) == 2 && !slices.Contains(r.apiCommands, w[1]) {
			return true, fmt.Errorf("%s: %v is not one of %v", w[0], w[1:], r.apiCommands)
		}
		return true, nil
	case scriptPath.MatchString(w[0]):
		if !r.path(w[0]) {
			return true, fmt.Errorf("no %s in a generated repository", w[0])
		}
		return true, nil
	case w[0] == "git":
		// Committing is part of the work; git is the one tool outside nodekit and the generated repository.
		if len(w) < 2 || !slices.Contains([]string{"add", "commit", "push", "switch"}, w[1]) {
			return true, fmt.Errorf("git: subcommand %v is not one a skill may cite", w[1:])
		}
		return true, nil
	}
	return false, nil
}

func (r commandResolver) path(p string) bool {
	p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
	return p == "" || p == "." || p == ".." || r.paths[p]
}

func placeholder(w string) bool { return strings.HasPrefix(w, "<") || strings.HasPrefix(w, "[") }

func (r commandResolver) nodekitArgs(w []string) error {
	if len(w) == 0 {
		return nil // the program named alone
	}
	flags, ok := r.nodekit[w[0]]
	if !ok {
		return fmt.Errorf("nodekit has no subcommand %q", w[0])
	}
	for _, a := range w[1:] {
		switch name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); {
		case strings.HasPrefix(a, "-"):
			if !slices.Contains(flags, name) {
				return fmt.Errorf("nodekit %s has no flag %s", w[0], a)
			}
		case w[0] == "add" && !placeholder(a) && (!slices.Contains(AvailableParts(), a) || slices.Contains(testParts, a)):
			return fmt.Errorf("nodekit add: %q is not a part this kit generates", a)
		}
	}
	return nil
}

func (r commandResolver) goArgs(w []string) error {
	if len(w) == 0 {
		return errors.New("go: no subcommand")
	}
	var args []string
	for _, a := range w[1:] {
		if !strings.HasPrefix(a, "-") {
			args = append(args, a)
		}
	}
	switch w[0] {
	case "tool":
		if len(w) < 2 || !slices.Contains(r.tools, w[1]) {
			return fmt.Errorf("go tool: %v is not a tool in the generated go.mod (%v)", w[1:], r.tools)
		}
		if w[1] == "nodekit" {
			return r.nodekitArgs(w[2:])
		}
	case "run", "get":
		if len(args) == 0 {
			return fmt.Errorf("go %s: no target", w[0])
		}
		module, _, _ := strings.Cut(args[0], "@")
		switch {
		case w[0] == "run" && module == KitModule+"/cmd/nodekit":
			return r.nodekitArgs(w[slices.Index(w, args[0])+1:])
		case w[0] == "get" && module == KitModule:
		case w[0] == "run" && strings.Contains(r.ci, "go run "+args[0]):
		default:
			return fmt.Errorf("go %s %s is neither the kit nor run by the generated CI", w[0], args[0])
		}
	case "test", "vet":
		for _, a := range args {
			if !r.path(strings.TrimSuffix(a, "...")) {
				return fmt.Errorf("go %s: no package %s in a generated repository", w[0], a)
			}
		}
	case "mod":
		if len(args) != 1 || args[0] != "tidy" {
			return fmt.Errorf("go mod %v is not one a skill may cite", args)
		}
	default:
		return fmt.Errorf("go %s is not one a skill may cite", w[0])
	}
	return nil
}

func (r commandResolver) pnpmArgs(w []string) error {
	if len(w) > 0 && w[0] == "run" {
		w = w[1:]
	}
	switch {
	case len(w) == 0:
		return errors.New("pnpm: no script")
	case w[0] == "install":
	case !r.pnpmScripts[w[0]]:
		return fmt.Errorf("pnpm %s: the generated ui/package.json has no such script", w[0])
	}
	return nil
}

func (r commandResolver) adminArgs(w []string) error {
	if len(w) == 0 {
		return nil
	}
	verb := w[0]
	if verb == "token" && len(w) > 1 {
		verb += " " + w[1]
	}
	flags, ok := r.admin[verb]
	if !ok {
		return fmt.Errorf("admin has no verb %q", verb)
	}
	for _, a := range w[1:] {
		name, _, _ := strings.Cut(strings.TrimLeft(strings.Trim(a, "[]"), "-"), "=")
		if strings.HasPrefix(strings.Trim(a, "["), "-") && !slices.Contains(flags, name) {
			return fmt.Errorf("admin %s has no flag %s", verb, a)
		}
	}
	return nil
}

// Every command a skill cites exists in nodekit or in a repository generated from the covering set.
func TestEverySkillCommandResolves(t *testing.T) {
	r := newCommandResolver(t)
	for name, text := range skills(t) {
		block, inline := skillCommands(text)
		for _, cmd := range block {
			if cited, err := r.resolve(cmd); !cited {
				t.Errorf("%s: %q in a sh block starts with no program a skill may cite", name, cmd)
			} else if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		for _, cmd := range inline {
			if _, err := r.resolve(cmd); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// Skills name no person, owner or host: the kit's owner appears only in its module path and codegen image.
func TestNoOwnerOrHostInSkills(t *testing.T) {
	kitOwner := strings.Split(KitModule, "/")[1]
	for name, text := range skills(t) {
		text = strings.ReplaceAll(strings.ReplaceAll(text, KitModule, ""), codegenRepository, "")
		if strings.Contains(text, kitOwner) {
			t.Errorf("%s names %s outside the kit's module path and codegen image", name, kitOwner)
		}
		for _, m := range ownerRef.FindAllString(text, -1) {
			t.Errorf("%s names an owner: %s", name, m)
		}
		for _, m := range literalURL.FindAllString(text, -1) {
			t.Errorf("%s names a host: %s…", name, m)
		}
	}
}
