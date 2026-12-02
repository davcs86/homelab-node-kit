package admincli_test

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/admincli"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

var pw = strings.Repeat("stdin-secret-", 2)

type cli struct {
	// sources and mode, when set, are the tenant's identity sources and AUTH_MODE.
	sources []string
	mode    string
	db      *store.DB
	rs      acl.RoleSet
	stdout  bytes.Buffer
	stderr  bytes.Buffer
}

func newCLI(t *testing.T) *cli {
	db, rs := kittest.Open(t)
	return &cli{db: db, rs: rs}
}

func (c *cli) run(stdin string, args ...string) error {
	c.stdout.Reset()
	c.stderr.Reset()
	return admincli.Run(context.Background(), admincli.Env{
		DB: c.db, Roles: c.rs, Stdin: strings.NewReader(stdin), Stdout: &c.stdout, Stderr: &c.stderr,
		Sources: c.sources, AuthMode: c.mode,
	}, args)
}

func (c *cli) must(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	if err := c.run(stdin, args...); err != nil {
		t.Fatalf("%v: %v (stderr %q)", args, err, c.stderr.String())
	}
	return c.stdout.String()
}

func (c *cli) users(t *testing.T) int {
	t.Helper()
	var n int
	if err := c.db.Reader().QueryRow("SELECT count(*) FROM users").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (c *cli) login(t *testing.T, username, password string) error {
	t.Helper()
	_, err := local.NewSource(c.db).Authenticate(context.Background(), username, password)
	return err
}

func TestCreateReadsPasswordFromStdinOnly(t *testing.T) {
	c := newCLI(t)
	c.must(t, pw+"\n", "create", "ana", "--role", "editor")
	if err := c.login(t, "ana", pw); err != nil {
		t.Fatalf("login with the stdin password: %v", err)
	}
	if strings.Contains(c.stdout.String()+c.stderr.String(), pw) {
		t.Fatal("the password was printed")
	}

	t.Setenv("PASSWORD", pw)
	t.Setenv("ADMIN_PASSWORD", pw)
	for name, try := range map[string]struct {
		stdin string
		args  []string
	}{
		"password flag":    {"", []string{"create", "ben", "--role", "editor", "--password", pw}},
		"empty stdin":      {"", []string{"create", "ben", "--role", "editor"}},
		"short password":   {strings.Repeat("a", 15) + "\n", []string{"create", "ben", "--role", "editor"}},
		"unknown role":     {pw + "\n", []string{"create", "ben", "--role", "owner"}},
		"no role":          {pw + "\n", []string{"create", "ben"}},
		"existing user":    {pw + "\n", []string{"create", "ana", "--role", "editor"}},
		"extra positional": {pw + "\n", []string{"create", "ben", "--role", "editor", "cara"}},
	} {
		if err := c.run(try.stdin, try.args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if strings.Contains(c.stdout.String()+c.stderr.String(), pw) {
			t.Errorf("%s: the password was printed", name)
		}
	}
	if n := c.users(t); n != 1 {
		t.Fatalf("%d users after refused creates, want 1", n)
	}
	// Only the first line of stdin is the password.
	c.must(t, pw+"\nsecond line\n", "create", "ben", "--role", "reader")
	if err := c.login(t, "ben", pw); err != nil {
		t.Fatal(err)
	}
}

func TestDisableRevokesSessionsAndEnableRestoresLogin(t *testing.T) {
	c := newCLI(t)
	ctx := context.Background()
	c.must(t, pw+"\n", "create", "ana", "--role", "editor")
	res, err := local.NewSource(c.db).Authenticate(ctx, "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Writer().Exec("INSERT INTO sessions (token_hash, user_id, source, expires_at) VALUES ('h', $1, 'local', $2)", res.Subject, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	c.must(t, "", "disable", "ana")
	var n int
	if err := c.db.Reader().QueryRow("SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions after disable: %d, %v", n, err)
	}
	if err := c.login(t, "ana", pw); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("disabled login: %v", err)
	}
	if out := c.must(t, "", "list"); !strings.Contains(out, "ana") || !strings.Contains(out, "disabled") {
		t.Fatalf("list = %q", out)
	}
	c.must(t, "", "enable", "ana")
	if err := c.login(t, "ana", pw); err != nil {
		t.Fatal(err)
	}
	if err := c.run("", "disable", "nobody"); err == nil {
		t.Fatal("disabled an unknown user")
	}
}

func TestResetPasswordAssignRevokeGrantUngrant(t *testing.T) {
	c := newCLI(t)
	ctx := context.Background()
	c.must(t, pw+"\n", "create", "ana", "--role", "reader")
	next := strings.Repeat("n", 16)
	if err := c.run(strings.Repeat("n", 8)+"\n", "reset-password", "ana"); err == nil {
		t.Fatal("short reset accepted")
	}
	c.must(t, next+"\n", "reset-password", "ana")
	if err := c.login(t, "ana", next); err != nil {
		t.Fatal(err)
	}
	res, _ := local.NewSource(c.db).Authenticate(ctx, "ana", next)
	id := res.Subject

	c.must(t, "", "assign", "ana", "editor")
	roles, err := acl.UserRoles(ctx, c.db, id)
	if err != nil || !slices.Equal(roles, []string{"editor", "reader"}) {
		t.Fatalf("roles after assign = %v, %v", roles, err)
	}
	c.must(t, "", "revoke", "ana", "reader")
	if roles, _ := acl.UserRoles(ctx, c.db, id); !slices.Equal(roles, []string{"editor"}) {
		t.Fatalf("roles after revoke = %v", roles)
	}
	if err := c.run("", "assign", "ana", "owner"); err == nil {
		t.Fatal("unknown role assigned")
	}
	if out := c.must(t, "", "list"); !strings.Contains(out, "editor") {
		t.Fatalf("list = %q", out)
	}

	c.must(t, "", "revoke", "ana", "editor")
	c.must(t, "", "grant", "ana", "report", "r1", "reader")
	authz := acl.NewAuthorizer(c.db, c.rs)
	p := principal.Principal{Kind: principal.User, UserID: id}
	if ok, err := authz.Allow(ctx, p, "report:read", "report", "r1"); err != nil || !ok {
		t.Fatalf("grant not effective: %v %v", ok, err)
	}
	c.must(t, "", "ungrant", "ana", "report", "r1", "reader")
	if ok, _ := authz.Allow(ctx, p, "report:read", "report", "r1"); ok {
		t.Fatal("ungrant not effective")
	}
}

func TestTokenCreatePrintsTheTokenOnce(t *testing.T) {
	c := newCLI(t)
	ctx := context.Background()
	c.must(t, pw+"\n", "create", "ana", "--role", "editor")
	out := c.must(t, "", "token", "create", "ana", "--name", "laptop", "--scope", "reports.read", "--ttl", "720h")
	tok := strings.TrimSpace(out)
	p, err := session.NewTokens(c.db).Resolve(ctx, tok)
	if err != nil {
		t.Fatalf("printed token does not resolve: %v", err)
	}
	if !slices.Equal(p.Scopes, []string{"reports.read"}) {
		t.Fatalf("scopes = %v", p.Scopes)
	}
	for name, args := range map[string][]string{
		"unknown scope": {"token", "create", "ana", "--name", "x", "--scope", "reports.admin", "--ttl", "1h"},
		"no scope":      {"token", "create", "ana", "--name", "x", "--ttl", "1h"},
		"no ttl":        {"token", "create", "ana", "--name", "x", "--scope", "reports.read"},
		"no name":       {"token", "create", "ana", "--scope", "reports.read", "--ttl", "1h"},
		"unknown user":  {"token", "create", "nobody", "--name", "x", "--scope", "reports.read", "--ttl", "1h"},
		"unknown verb":  {"token", "delete", "ana"},
	} {
		if err := c.run("", args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if c.stdout.Len() != 0 {
			t.Errorf("%s: printed %q", name, c.stdout.String())
		}
	}
}

func TestUnknownVerbAndUsage(t *testing.T) {
	c := newCLI(t)
	if err := c.run(""); err == nil {
		t.Fatal("no verb accepted")
	}
	if err := c.run("", "frobnicate"); err == nil {
		t.Fatal("unknown verb accepted")
	}
}

func TestExternalUserAndLink(t *testing.T) {
	c := newCLI(t)
	const iss = "https://sso.example.test"
	out := c.must(t, "", "create-external", "cy", "--issuer", iss, "--subject", "s-cy")
	if !strings.Contains(out, "created cy") {
		t.Fatalf("stdout %q", out)
	}
	c.must(t, pw+"\n", "create", "ana", "--role", "reader")
	c.must(t, "", "link", "ana", "--issuer", iss, "--subject", "s-ana")
	for _, sub := range []string{"s-cy", "s-ana"} {
		if _, err := identity.FindUser(context.Background(), c.db, identity.Result{Issuer: iss, Subject: sub}); err != nil {
			t.Errorf("%s: %v", sub, err)
		}
	}
	for _, args := range [][]string{
		{"link", "ana", "--issuer", iss},
		{"create-external", "dee", "--subject", "s"},
		{"link", "ana", "--issuer", "local", "--subject", "x"},
		{"link", "nobody", "--issuer", iss, "--subject", "s-x"},
		{"create-external", "ana", "--issuer", iss, "--subject", "s-new"},
	} {
		if err := c.run("", args...); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
	for _, name := range []string{" dee", "\u212Aay", "\u0130ana"} {
		if err := c.run("", "create-external", name, "--issuer", iss, "--subject", "s-"+name); err == nil || !strings.Contains(err.Error(), "must match") {
			t.Errorf("create-external %q: %v", name, err)
		}
	}
	if !strings.Contains(c.stderr.String(), `"action":"CreateExternalUser"`) {
		t.Errorf("no audit line on stderr: %q", c.stderr.String())
	}
	if n := c.users(t); n != 2 {
		t.Fatalf("%d users, want 2", n)
	}
	// list shows a directory user's roles as their last sign-in through the issuer recorded them.
	if out := c.must(t, "", "list"); !regexp.MustCompile(`(?m)^cy +enabled +directory +-$`).MatchString(out) {
		t.Fatalf("before any sign-in:\n%s", out)
	}
	if _, err := c.db.Writer().Exec(`INSERT INTO directory_roles (user_id, role) SELECT id, 'reader' FROM users WHERE username = 'cy'`); err != nil {
		t.Fatal(err)
	}
	if out := c.must(t, "", "list"); !regexp.MustCompile(`(?m)^cy +enabled +directory +reader$`).MatchString(out) {
		t.Fatalf("after a sign-in gave reader:\n%s", out)
	}
}

// TestWithoutLocalSignInTheCLICreatesNoPassword: without password sign-in, create and reset-password are refused
// saying why; the other verbs work, and the last directory administrator stays enabled beside a local one.
func TestWithoutLocalSignInTheCLICreatesNoPassword(t *testing.T) {
	const iss = "https://sso.example.test"
	for name, env := range map[string]struct {
		sources []string
		mode    string
	}{
		"sso only":             {[]string{"sso"}, "oidc"},
		"both, AUTH_MODE oidc": {[]string{"local", "sso"}, "oidc"},
		"ldap only":            {[]string{"ldap"}, "local"},
		"ldap and sso":         {[]string{"ldap", "sso"}, "both"},
	} {
		t.Run(name, func(t *testing.T) {
			db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
			c := &cli{db: db, rs: rs, sources: env.sources, mode: env.mode}
			// A local administrator from before, who can no longer sign in.
			if _, err := local.Create(context.Background(), db, "ana", pw, "admin"); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"create", "bo", "--role", "admin"}, {"reset-password", "ana"}} {
				err := c.run(pw+"\n", args...)
				if err == nil || !strings.Contains(err.Error(), "password sign-in is off") {
					t.Errorf("%v: %v, want a refusal naming why", args, err)
				}
			}
			c.must(t, "", "create-external", "dm", "--issuer", iss, "--subject", "s-dm")
			c.must(t, "", "create-external", "dn", "--issuer", iss, "--subject", "s-dn")
			for _, who := range []string{"dm", "dn"} {
				if _, err := db.Writer().Exec(`INSERT INTO directory_roles (user_id, role) SELECT id, 'admin' FROM users WHERE username = $1`, who); err != nil {
					t.Fatal(err)
				}
			}
			c.must(t, "", "link", "ana", "--issuer", iss, "--subject", "s-ana")
			c.must(t, "", "disable", "dn")
			if err := c.run("", "disable", "dm"); err == nil || !errors.Is(err, useradmin.ErrLastManager) {
				t.Fatalf("disabling the last directory administrator: %v", err)
			}
			c.must(t, "", "enable", "dn")
			c.must(t, "", "disable", "dm")
			if out := c.must(t, "", "list"); !strings.Contains(out, "dm") || !strings.Contains(out, "disabled") {
				t.Fatalf("list:\n%s", out)
			}
		})
	}
}

// TestRolesListsEachRoleWithItsPermissions: one line per role, sorted, its permissions comma-separated.
func TestRolesListsEachRoleWithItsPermissions(t *testing.T) {
	c := newCLI(t)
	out := c.must(t, "", "roles")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if lines[0] != "ROLE PERMISSIONS" {
		t.Fatalf("header %q", lines[0])
	}
	got := map[string]string{}
	for _, l := range lines[1:] {
		name, perms, _ := strings.Cut(l, " ")
		got[name] = perms
	}
	for name, perms := range c.rs.Roles() {
		if got[name] != strings.Join(perms, ",") {
			t.Errorf("%s: %q, want %q", name, got[name], strings.Join(perms, ","))
		}
	}
	if len(got) != len(c.rs.Roles()) {
		t.Fatalf("roles %v", got)
	}
	if !slices.IsSortedFunc(lines[1:], strings.Compare) {
		t.Fatalf("not sorted:\n%s", out)
	}
}
