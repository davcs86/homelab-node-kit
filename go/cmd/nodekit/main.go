// Command nodekit generates a tenant repository from nodekit.yaml and keeps its kit-owned files current.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/davcs86/homelab-node-kit/go/scaffold"
)

const usage = `usage: nodekit <command>
  new [--config <file>] [--kit-path <dir>] [<dir>]   generate a repository (default: the current directory)
  add <part>                                         add a part to nodekit.yaml and write its files
  check [--manifest]                                 kit-owned files match nodekit.yaml; or validate edge-tenant.yml
  upgrade                                            move to this nodekit's kit version and rewrite kit-owned files
  gen                                                regenerate gen/ from proto/ (NODEKIT_CODEGEN=local: buf on PATH)
  cross-product count | get <index>                  the release gate's configurations: how many, or one as nodekit.yaml`

var errUsage = errors.New("nodekit: invalid arguments; see usage")

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, usage)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	fs := flag.NewFlagSet("nodekit "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "new":
		config := fs.String("config", "", "nodekit.yaml to generate from (default: <dir>/nodekit.yaml)")
		kitPath := fs.String("kit-path", "", "local kit checkout (its go/ directory) to replace the kit module with")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 1 {
			return errUsage
		}
		dir := "."
		if fs.NArg() == 1 {
			dir = fs.Arg(0)
		}
		if *config == "" {
			*config = dir + "/" + scaffold.ConfigFile
		}
		b, err := os.ReadFile(*config)
		if err != nil {
			return err
		}
		if err := scaffold.New(ctx, dir, b, scaffold.NewOptions{KitPath: *kitPath}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "generated %s\n", dir)
		return nil
	case "add":
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return errUsage
		}
		return inRoot(func(root string) error { return scaffold.Add(ctx, root, fs.Arg(0), stdout) })
	case "check":
		manifest := fs.Bool("manifest", false, "validate edge-tenant.yml against the edge platform's schema")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		return inRoot(func(root string) error {
			if *manifest {
				if err := scaffold.CheckManifest(root); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "%s passes the edge platform's schema\n", scaffold.ManifestFile)
				return nil
			}
			problems, err := scaffold.Check(root)
			if err != nil {
				return err
			}
			printNotices(stdout, root)
			if len(problems) > 0 {
				return fmt.Errorf("nodekit check:\n  %s", strings.Join(problems, "\n  "))
			}
			fmt.Fprintln(stdout, "kit-owned files match", scaffold.ConfigFile)
			return nil
		})
	case "upgrade":
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		version, err := kitVersion()
		if err != nil {
			return err
		}
		return inRoot(func(root string) error {
			if err := scaffold.Upgrade(ctx, root, version); err != nil {
				return err
			}
			printNotices(stdout, root)
			return nil
		})
	case "gen":
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		return inRoot(func(root string) error { return scaffold.Gen(ctx, root) })
	case "cross-product":
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() == 0 {
			return errUsage
		}
		docs, err := scaffold.CrossProduct(nil)
		if err != nil {
			return err
		}
		switch {
		case fs.Arg(0) == "count" && fs.NArg() == 1:
			fmt.Fprintln(stdout, len(docs))
			return nil
		case fs.Arg(0) == "get" && fs.NArg() == 2:
			i, err := strconv.Atoi(fs.Arg(1))
			if err != nil || i < 0 || i >= len(docs) {
				return fmt.Errorf("nodekit: cross-product index %q is not in 0..%d", fs.Arg(1), len(docs)-1)
			}
			_, err = stdout.Write(docs[i])
			return err
		}
		return errUsage
	default:
		return errUsage
	}
}

func printNotices(w io.Writer, root string) {
	for _, n := range scaffold.Notices(root) {
		fmt.Fprintln(w, "notice:", n)
	}
}

func inRoot(f func(root string) error) error {
	root, err := scaffold.FindRoot(".")
	if err != nil {
		return err
	}
	return f(root)
}

// kitVersion is the version of the kit module this binary was built from, as go.mod required it.
func kitVersion() (string, error) {
	bi, ok := debug.ReadBuildInfo()
	if ok {
		v := ""
		if bi.Main.Path == scaffold.KitModule {
			v = bi.Main.Version
		}
		for _, d := range bi.Deps {
			if d.Path == scaffold.KitModule {
				v = d.Version
			}
		}
		if v != "" && v != "(devel)" {
			return v, nil
		}
	}
	return "", errors.New("nodekit: upgrade needs a released kit; run it as `go tool nodekit upgrade` after `go get " + scaffold.KitModule + "@<version>`")
}
