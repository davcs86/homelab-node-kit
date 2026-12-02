package scaffold

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// CodegenEnv set to "local" makes Gen run buf and its plugins from PATH instead of the codegen image.
const CodegenEnv = "NODEKIT_CODEGEN"

// ErrNoConfig means no directory from the start upwards holds nodekit.yaml.
var ErrNoConfig = errors.New("scaffold: no " + ConfigFile + " here or in any parent directory")

// NewOptions adjusts New.
type NewOptions struct {
	// KitPath, when set, adds a replace directive pointing the kit module at this local checkout.
	KitPath string
}

// New generates a tenant repository in dir from config, then generates code and tidies go.mod.
// It refuses to overwrite any file except a nodekit.yaml equal to config.
func New(ctx context.Context, dir string, config []byte, opts NewOptions) error {
	cfg, err := ParseConfig(config)
	if err != nil {
		return err
	}
	files, err := Render(cfg)
	if err != nil {
		return err
	}
	var exist []string
	for _, p := range append(paths(files), "go.mod", "go.sum") {
		if _, err := os.Lstat(filepath.Join(dir, p)); err == nil {
			exist = append(exist, filepath.FromSlash(p))
		}
	}
	if len(exist) > 0 {
		return fmt.Errorf("scaffold: new writes only into a fresh repository; these exist: %s", strings.Join(exist, ", "))
	}
	if b, err := os.ReadFile(filepath.Join(dir, ConfigFile)); err == nil && !bytes.Equal(b, config) {
		return fmt.Errorf("scaffold: %s exists and differs from the given configuration", ConfigFile)
	}
	gomod, err := goMod(cfg, opts.KitPath)
	if err != nil {
		return err
	}
	files = append(files,
		File{Path: ConfigFile, Owner: Tenant, Data: config, Mode: 0o644},
		File{Path: "go.mod", Owner: Tenant, Data: gomod, Mode: 0o644})
	if err := write(dir, files, true); err != nil {
		return err
	}
	return finish(ctx, dir)
}

func goMod(cfg Config, kitPath string) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "module %s\n\ngo %s\n\nrequire %s %s\n\ntool %s/cmd/nodekit\n", cfg.ModulePath(), goVersion, KitModule, cfg.Kit, KitModule)
	if kitPath != "" {
		abs, err := filepath.Abs(kitPath)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\nreplace %s => %s\n", KitModule, strconv.Quote(abs))
	}
	return []byte(b.String()), nil
}

// finish regenerates code, then tidies go.mod, which needs the generated packages to exist.
func finish(ctx context.Context, dir string) error {
	if err := Gen(ctx, dir); err != nil {
		return err
	}
	return goCmd(ctx, dir, "mod", "tidy")
}

func paths(files []File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

// write writes kit files, and tenant files only when absent or when all is set.
func write(dir string, files []File, all bool) error {
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if f.Owner == Tenant && !all {
			if _, err := os.Lstat(p); err == nil {
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if f.Link != "" {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err := os.Symlink(f.Link, p); err != nil {
				return err
			}
			continue
		}
		if err := os.WriteFile(p, f.Data, f.Mode); err != nil {
			return err
		}
		if err := os.Chmod(p, f.Mode); err != nil {
			return err
		}
	}
	return nil
}

// FindRoot returns the nearest directory from start upwards that holds nodekit.yaml.
func FindRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ConfigFile)); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", ErrNoConfig
		}
		dir = parent
	}
}

func readConfig(dir string) (Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil {
		return Config{}, fmt.Errorf("scaffold: %w", err)
	}
	return ParseConfig(b)
}

// Check returns one line per kit-owned file that differs from what nodekit.yaml generates, per entry a
// part needs that edge-tenant.yml lacks, and when go.mod or ui/package.json pins another kit version.
func Check(dir string) ([]string, error) {
	cfg, err := readConfig(dir)
	if err != nil {
		return nil, err
	}
	files, err := Render(cfg)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, f := range files {
		if f.Owner != Kit {
			continue
		}
		if msg := compare(dir, f); msg != "" {
			problems = append(problems, filepath.FromSlash(f.Path)+": "+msg)
		}
	}
	manifest, err := manifestProblems(dir, cfg)
	if err != nil {
		return nil, err
	}
	problems = append(problems, manifest...)
	problems = append(problems, uiPinProblems(dir, cfg)...)
	if v, err := requiredKit(dir); err != nil {
		problems = append(problems, "go.mod: "+err.Error())
	} else if v != cfg.Kit {
		problems = append(problems, fmt.Sprintf("go.mod: requires the kit at %s, %s says %s", v, ConfigFile, cfg.Kit))
	}
	return problems, nil
}

// compare describes how the file on disk differs from f, or returns "" when it does not.
func compare(dir string, f File) string {
	p := filepath.Join(dir, filepath.FromSlash(f.Path))
	info, err := os.Lstat(p)
	if err != nil {
		return "missing"
	}
	if f.Link != "" {
		if target, err := os.Readlink(p); err != nil || target != f.Link {
			return "must be a symbolic link to " + f.Link
		}
		return ""
	}
	if !info.Mode().IsRegular() {
		return "must be a regular file"
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err.Error()
	}
	if !bytes.Equal(b, f.Data) {
		return "edited; kit-owned files are regenerated, change " + ConfigFile + " or the kit instead"
	}
	if info.Mode().Perm() != f.Mode {
		return fmt.Sprintf("mode is %v, want %v", info.Mode().Perm(), f.Mode)
	}
	return ""
}

var requireLine = regexp.MustCompile(`(?m)^\s*(?:require\s+)?` + regexp.QuoteMeta(KitModule) + `\s+(v\S+)`)

func requiredKit(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", err
	}
	m := requireLine.FindSubmatch(b)
	if m == nil {
		return "", fmt.Errorf("does not require %s", KitModule)
	}
	return string(m[1]), nil
}

// UIPackageFile is the UI's package manifest; it pins the kit's npm packages at the kit version.
const UIPackageFile = "ui/package.json"

var kitPackagePin = regexp.MustCompile(`("@hom3lab/node-kit-(?:server|ui)"\s*:\s*")([^"]*)(")`)

// uiPinProblems names each kit package ui/package.json does not pin at nodekit.yaml's kit version.
func uiPinProblems(dir string, cfg Config) []string {
	if !slices.Contains(cfg.Parts, "ui") {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(UIPackageFile)))
	if err != nil {
		return []string{UIPackageFile + ": " + err.Error()}
	}
	var pkg struct {
		Dependencies, DevDependencies map[string]string
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		return []string{UIPackageFile + ": " + err.Error()}
	}
	var problems []string
	for _, name := range []string{"@hom3lab/node-kit-server", "@hom3lab/node-kit-ui"} {
		v, ok := pkg.DevDependencies[name]
		if !ok {
			v = pkg.Dependencies[name]
		}
		if v != npmVersion(cfg.Kit) {
			problems = append(problems, fmt.Sprintf("%s: %s is %q, %s says kit %s", UIPackageFile, name, v, ConfigFile, cfg.Kit))
		}
	}
	return problems
}

// pinUIPackages sets the kit packages in an existing ui/package.json to the kit version.
func pinUIPackages(dir string, cfg Config) error {
	p := filepath.Join(dir, filepath.FromSlash(UIPackageFile))
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	pinned := kitPackagePin.ReplaceAll(b, []byte("${1}"+npmVersion(cfg.Kit)+"${3}"))
	if bytes.Equal(pinned, b) {
		return nil
	}
	return os.WriteFile(p, pinned, 0o644)
}

// unedited refuses when a kit-owned file differs from the hash nodekit.sum recorded when it was written.
func unedited(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, SumFile))
	if err != nil {
		return fmt.Errorf("scaffold: %w", err)
	}
	var edited []string
	for _, line := range strings.Split(string(b), "\n") {
		sum, p, ok := strings.Cut(line, "  ")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		f := File{Path: p}
		full := filepath.Join(dir, filepath.FromSlash(p))
		if target, err := os.Readlink(full); err == nil {
			f.Link = target
		} else if f.Data, err = os.ReadFile(full); err != nil {
			edited = append(edited, filepath.FromSlash(p))
			continue
		}
		if digest(f) != sum {
			edited = append(edited, filepath.FromSlash(p))
		}
	}
	if len(edited) > 0 {
		return fmt.Errorf("scaffold: kit-owned files were edited, so nothing was changed; restore them first: %s", strings.Join(edited, ", "))
	}
	return nil
}

// recorded returns the paths nodekit.sum lists.
func recorded(dir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, SumFile))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if _, p, ok := strings.Cut(line, "  "); ok && !strings.HasPrefix(line, "#") {
			out = append(out, p)
		}
	}
	return out, nil
}

// Add adds part to nodekit.yaml and writes its files. It changes nothing when a kit-owned file was edited.
// It never edits edge-tenant.yml: it prints to out the entries the part needs that the manifest lacks.
func Add(ctx context.Context, dir, part string, out io.Writer) error {
	cfg, err := readConfig(dir)
	if err != nil {
		return err
	}
	if slices.Contains(cfg.Parts, part) {
		return fmt.Errorf("scaffold: part %q is already in %s", part, ConfigFile)
	}
	err = update(ctx, dir, func(doc *yaml.Node) error {
		seq := mappingValue(doc, "parts")
		if seq == nil || seq.Kind != yaml.SequenceNode {
			return fmt.Errorf("scaffold: %s has no parts list", ConfigFile)
		}
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: part})
		return nil
	})
	if err != nil {
		return err
	}
	if cfg, err = readConfig(dir); err != nil {
		return err
	}
	lacking, snippet, err := partProblems(dir, cfg, part)
	if err != nil || len(lacking) == 0 {
		return err
	}
	_, err = fmt.Fprintf(out, "Merge into %s; nodekit check fails until it holds these entries:\n%s", ManifestFile, snippet)
	return err
}

// Upgrade moves the repository to kit version: nodekit.yaml, go.mod, the kit packages ui/package.json pins
// and every kit-owned file.
// It changes nothing when a kit-owned file was edited.
func Upgrade(ctx context.Context, dir, version string) error {
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("scaffold: %q is not a kit version", version)
	}
	return update(ctx, dir, func(doc *yaml.Node) error {
		v := mappingValue(doc, "kit")
		if v == nil || v.Kind != yaml.ScalarNode {
			return fmt.Errorf("scaffold: %s has no kit version", ConfigFile)
		}
		v.Value = version
		return nil
	})
}

// update applies edit to nodekit.yaml and regenerates. Every check runs before the first write.
func update(ctx context.Context, dir string, edit func(*yaml.Node) error) error {
	if err := unedited(dir); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("scaffold: %s: %w", ConfigFile, err)
	}
	if err := edit(&doc); err != nil {
		return err
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	cfg, err := ParseConfig(out.Bytes())
	if err != nil {
		return err
	}
	files, err := Render(cfg)
	if err != nil {
		return err
	}
	old, err := recorded(dir)
	if err != nil {
		return err
	}
	var taken []string
	for _, f := range files {
		if f.Owner != Kit || f.Path == SumFile || slices.Contains(old, f.Path) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(f.Path))); err == nil {
			taken = append(taken, filepath.FromSlash(f.Path))
		}
	}
	if len(taken) > 0 {
		return fmt.Errorf("scaffold: nothing was changed; these files are yours, but the kit now writes them: %s", strings.Join(taken, ", "))
	}
	if err := os.WriteFile(filepath.Join(dir, ConfigFile), out.Bytes(), 0o644); err != nil {
		return err
	}
	if err := goCmd(ctx, dir, "mod", "edit", "-require="+KitModule+"@"+cfg.Kit); err != nil {
		return err
	}
	if err := write(dir, files, false); err != nil {
		return err
	}
	if slices.Contains(cfg.Parts, "ui") {
		if err := pinUIPackages(dir, cfg); err != nil {
			return err
		}
	}
	current := paths(files)
	for _, p := range old {
		if !slices.Contains(current, p) {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(p))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return finish(ctx, dir)
}

// mappingValue returns the value node of key in the document's top-level mapping.
func mappingValue(doc *yaml.Node, key string) *yaml.Node {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	m := doc.Content[0].Content
	for i := 0; i+1 < len(m); i += 2 {
		if m[i].Value == key {
			return m[i+1]
		}
	}
	return nil
}

// genDirs are the directories buf.gen.yaml writes, which Gen empties first.
func genDirs(cfg Config) []string {
	if slices.Contains(cfg.Parts, "ui") {
		return []string{"gen", "ui/src/lib/gen"}
	}
	return []string{"gen"}
}

// Gen regenerates genDirs from proto/ with the kit's codegen image, or with buf from PATH when
// NODEKIT_CODEGEN=local.
func Gen(ctx context.Context, dir string) error {
	cfg, err := readConfig(dir)
	if err != nil {
		return err
	}
	for _, out := range genDirs(cfg) {
		if err := os.RemoveAll(filepath.Join(dir, filepath.FromSlash(out))); err != nil {
			return err
		}
	}
	var cmd *exec.Cmd
	switch mode := os.Getenv(CodegenEnv); mode {
	case "local":
		cmd = exec.CommandContext(ctx, "buf", "generate")
	case "":
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		cmd = exec.CommandContext(ctx, "docker", "run", "--rm",
			"--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
			"-v", abs+":/workspace", CodegenImage(cfg.Kit), "generate")
	default:
		return fmt.Errorf("scaffold: %s must be unset or local", CodegenEnv)
	}
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scaffold: code generation failed: %w\n%s", err, out)
	}
	return nil
}

func goCmd(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scaffold: go %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}
