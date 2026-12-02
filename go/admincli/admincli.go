// Package admincli implements the `admin` verbs: local accounts, role assignments, grants and access tokens.
package admincli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/identity/sessionsvc"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const usage = `usage: admin <verb>
  create <username> --role <role>        password on stdin
  list
  roles                                  each role and its permissions, from roles.yaml
  disable <username>
  enable <username>
  reset-password <username>              password on stdin
  assign <username> <role>
  revoke <username> <role>
  grant <username> <resource-type> <resource-id> <role>
  ungrant <username> <resource-type> <resource-id> <role>
  token create <username> --name <name> --scope <scope> [--scope <scope> ...] --ttl <duration>
  create-external <username> --issuer <issuer> --subject <subject>   roles from the issuer's groups
  link <username> --issuer <issuer> --subject <subject>              roles from then on from the issuer's groups
      the issuer is the provider's URL as the service is configured with it, or ldap for the directory, whose
      subject is the person's entryUUID
      link keeps the user's local password, sessions and access tokens, but drops their assigned roles:
      a local sign-in, a session or an access token of a linked user then holds no role at all`

// Env is what the verbs act on. Passwords are read from Stdin only; nothing secret is written
// except a new access token, once, to Stdout. Each change writes one audit line to Stderr.
type Env struct {
	DB     *store.DB
	Roles  acl.RoleSet
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Sources are the identity sources compiled in and AuthMode is AUTH_MODE; unset, password sign-in is assumed on.
	Sources  []string
	AuthMode string
}

// errNoLocalSignIn refuses a local password where nobody signs in with one.
var errNoLocalSignIn = errors.New("admin: password sign-in is off here (no local identity source, or AUTH_MODE is " +
	"oidc): people sign in through the directory or the provider; use create-external or link")

// localSignIn reports whether anyone can sign in with a password.
func (e Env) localSignIn() bool {
	return (e.Sources == nil || slices.Contains(e.Sources, "local")) && e.AuthMode != sessionsvc.AuthModeOIDC
}

var errUsage = errors.New("admin: invalid arguments; see usage")

// userID resolves username for action; a refusal is audited by its outcome, never with the name given.
func userID(ctx context.Context, env Env, action, username string) (string, error) {
	id, err := identity.UserID(ctx, env.DB, username)
	if err != nil {
		ops(env).Audit(ctx, useradmin.HostOperator, action, "", err)
	}
	return id, err
}

// ops returns the shared operations; their audit lines go to Stderr, so Stdout stays as it was.
func ops(env Env) *useradmin.Admin {
	w := env.Stderr
	if w == nil {
		w = io.Discard
	}
	var opts []useradmin.Option
	if !env.localSignIn() {
		opts = append(opts, useradmin.WithoutLocalSignIn())
	}
	return useradmin.New(env.DB, env.Roles, slog.New(slog.NewJSONHandler(w, nil)), opts...)
}

// Run runs the verb in args, which excludes the word "admin".
func Run(ctx context.Context, env Env, args []string) error {
	err := run(ctx, env, args)
	if errors.Is(err, errUsage) {
		fmt.Fprintln(env.Stderr, usage)
	}
	return err
}

func run(ctx context.Context, env Env, args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	verb, rest := args[0], args[1:]
	if (verb == "create" || verb == "reset-password") && !env.localSignIn() {
		return errNoLocalSignIn
	}
	switch verb {
	case "create":
		return create(ctx, env, rest)
	case "list":
		if _, err := parse(env, rest, 0, nil); err != nil {
			return err
		}
		return list(ctx, env)
	case "roles":
		if _, err := parse(env, rest, 0, nil); err != nil {
			return err
		}
		fmt.Fprintln(env.Stdout, "ROLE PERMISSIONS")
		roles := env.Roles.Roles()
		for _, name := range slices.Sorted(maps.Keys(roles)) {
			fmt.Fprintf(env.Stdout, "%s %s\n", name, strings.Join(roles[name], ","))
		}
		return nil
	case "disable", "enable":
		pos, err := parse(env, rest, 1, nil)
		if err != nil {
			return err
		}
		id, err := userID(ctx, env, "SetUserDisabled", pos[0])
		if err != nil {
			return err
		}
		if err := ops(env).SetDisabled(ctx, useradmin.HostOperator, id, verb == "disable"); err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "%sd %s\n", verb, pos[0])
		return nil
	case "reset-password":
		pos, err := parse(env, rest, 1, nil)
		if err != nil {
			return err
		}
		pw, err := readPassword(env.Stdin)
		if err != nil {
			return err
		}
		id, err := userID(ctx, env, "ResetPassword", pos[0])
		if err != nil {
			return err
		}
		if err := ops(env).ResetPassword(ctx, useradmin.HostOperator, id, pw); err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "password reset for %s; their sessions are revoked\n", pos[0])
		return nil
	case "assign", "revoke":
		pos, err := parse(env, rest, 2, nil)
		if err != nil {
			return err
		}
		action := map[string]string{"assign": "AssignRole", "revoke": "RevokeRole"}[verb]
		id, err := userID(ctx, env, action, pos[0])
		if err != nil {
			return err
		}
		if verb == "assign" {
			err = ops(env).AssignRole(ctx, useradmin.HostOperator, id, pos[1])
		} else {
			err = ops(env).RevokeRole(ctx, useradmin.HostOperator, id, pos[1])
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "%s %s: %s\n", verb, pos[0], pos[1])
		return nil
	case "grant", "ungrant":
		pos, err := parse(env, rest, 4, nil)
		if err != nil {
			return err
		}
		action := map[string]string{"grant": "Grant", "ungrant": "Ungrant"}[verb]
		id, err := userID(ctx, env, action, pos[0])
		if err != nil {
			return err
		}
		if verb == "grant" {
			err = ops(env).Grant(ctx, useradmin.HostOperator, id, pos[1], pos[2], pos[3])
		} else {
			err = ops(env).Ungrant(ctx, useradmin.HostOperator, id, pos[1], pos[2], pos[3])
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "%s %s: %s on %s %s\n", verb, pos[0], pos[3], pos[1], pos[2])
		return nil
	case "create-external", "link":
		return external(ctx, env, verb, rest)
	case "token":
		if len(rest) == 0 || rest[0] != "create" {
			return errUsage
		}
		return tokenCreate(ctx, env, rest[1:])
	default:
		return errUsage
	}
}

// parse takes n positional arguments, then flags; anything else is a usage error.
func parse(env Env, args []string, n int, flags func(*flag.FlagSet)) ([]string, error) {
	if len(args) < n {
		return nil, errUsage
	}
	pos := args[:n]
	for _, p := range pos {
		if p == "" || strings.HasPrefix(p, "-") {
			return nil, errUsage
		}
	}
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {}
	if flags != nil {
		flags(fs)
	}
	if err := fs.Parse(args[n:]); err != nil || fs.NArg() != 0 {
		return nil, errUsage
	}
	return pos, nil
}

func create(ctx context.Context, env Env, args []string) error {
	var role string
	pos, err := parse(env, args, 1, func(fs *flag.FlagSet) { fs.StringVar(&role, "role", "", "role to assign") })
	if err != nil {
		return err
	}
	if role == "" {
		return errUsage
	}
	pw, err := readPassword(env.Stdin)
	if err != nil {
		return err
	}
	if _, err := ops(env).CreateUser(ctx, useradmin.HostOperator, pos[0], pw, role); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "created %s with role %s\n", pos[0], role)
	return nil
}

// external creates a user with only an external identity, or links one to an existing user.
func external(ctx context.Context, env Env, verb string, args []string) error {
	var issuer, subject string
	pos, err := parse(env, args, 1, func(fs *flag.FlagSet) {
		fs.StringVar(&issuer, "issuer", "", "the provider's URL as the service is configured with it, or ldap")
		fs.StringVar(&subject, "subject", "", "the person's subject at the issuer; for ldap, their entryUUID")
	})
	if err != nil {
		return err
	}
	if issuer == "" || subject == "" {
		return errUsage
	}
	if verb == "create-external" {
		if _, err := ops(env).CreateExternalUser(ctx, useradmin.HostOperator, pos[0], issuer, subject); err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "created %s; roles come from the issuer's groups\n", pos[0])
		return nil
	}
	id, err := userID(ctx, env, "LinkIdentity", pos[0])
	if err != nil {
		return err
	}
	if err := ops(env).LinkIdentity(ctx, useradmin.HostOperator, id, issuer, subject); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "linked %s; roles come from the issuer's groups; a local sign-in now holds no role\n", pos[0])
	return nil
}

// readPassword returns the first line of r, without its line ending.
func readPassword(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("admin: the password is read from stdin")
	}
	line, err := bufio.NewReader(io.LimitReader(r, local.MaxPasswordLen+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("admin: reading the password from stdin failed")
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return "", errors.New("admin: no password on stdin")
	}
	return line, nil
}

func list(ctx context.Context, env Env) error {
	users, err := ops(env).List(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(env.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tSTATUS\tSOURCE\tROLES")
	for _, u := range users {
		status, source, roles := "enabled", "local", "-"
		if u.Disabled {
			status = "disabled"
		}
		if u.Source != identity.LocalIssuer {
			source = "directory"
		}
		// A directory user's roles are those their groups gave at their last sign-in through the issuer.
		if len(u.Roles) > 0 {
			roles = strings.Join(u.Roles, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Username, status, source, roles)
	}
	return tw.Flush()
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func tokenCreate(ctx context.Context, env Env, args []string) error {
	var name string
	var scopes stringList
	var ttl time.Duration
	pos, err := parse(env, args, 1, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "token name")
		fs.Var(&scopes, "scope", "scope from roles.yaml; repeatable")
		fs.DurationVar(&ttl, "ttl", 0, "lifetime, for example 720h")
	})
	if err != nil {
		return err
	}
	if name == "" || len(scopes) == 0 || ttl <= 0 {
		return errUsage
	}
	admin := ops(env)
	if err := admin.CheckScopes(scopes); err != nil {
		admin.Audit(ctx, useradmin.HostOperator, "CreateToken", "", err)
		return err
	}
	id, err := userID(ctx, env, "CreateToken", pos[0])
	if err != nil {
		return err
	}
	tok, _, err := admin.CreateToken(ctx, useradmin.HostOperator, id, name, scopes, ttl)
	if err != nil {
		return err
	}
	fmt.Fprintln(env.Stdout, tok)
	return nil
}
