package admincli_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// The CLI's mutations write one audit line each to stderr, naming the host operator and ids only.
func TestCLIAuditLinesLeaveStdoutAsItWas(t *testing.T) {
	c := newCLI(t)
	out := c.must(t, pw+"\n", "create", "ana", "--role", "editor")
	if out != "created ana with role editor\n" {
		t.Fatalf("stdout %q", out)
	}
	ana, err := identity.UserID(context.Background(), c.db, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		stdin  string
		args   []string
		stdout string
		action string
	}{
		{"", []string{"disable", "ana"}, "disabled ana\n", "SetUserDisabled"},
		{pw + "-2\n", []string{"reset-password", "ana"}, "password reset for ana; their sessions are revoked\n", "ResetPassword"},
		{"", []string{"assign", "ana", "reader"}, "assign ana: reader\n", "AssignRole"},
	} {
		if got := c.must(t, step.stdin, step.args...); got != step.stdout {
			t.Fatalf("%v: stdout %q, want %q", step.args, got, step.stdout)
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(c.stderr.String())), &line); err != nil {
			t.Fatalf("%v: stderr %q is not one JSON line: %v", step.args, c.stderr.String(), err)
		}
		want := map[string]any{"msg": "audit", "actor_kind": "host", "actor_id": "", "action": step.action, "target_id": ana, "outcome": "ok"}
		for k, v := range want {
			if line[k] != v {
				t.Errorf("%v: audit %s = %v, want %v", step.args, k, line[k], v)
			}
		}
		if strings.Contains(c.stderr.String(), pw) {
			t.Fatalf("%v: the audit line carries the password", step.args)
		}
	}
}

// reset-password resets the local password of a user who also has a directory identity; a user with no
// local identity is refused.
func TestCLIResetPasswordNeedsALocalIdentityOnly(t *testing.T) {
	c := newCLI(t)
	c.must(t, pw+"\n", "create", "ana", "--role", "editor")
	ana, err := identity.UserID(context.Background(), c.db, "ana")
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://sso.example.test"
	if _, err := c.db.Writer().Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, 's1')`, ana, issuer); err != nil {
		t.Fatal(err)
	}
	c.must(t, pw+"-2\n", "reset-password", "ana")
	if err := c.login(t, "ana", pw+"-2"); err != nil {
		t.Fatalf("the reset password does not work: %v", err)
	}
	if _, err := c.db.Writer().Exec(`INSERT INTO users (id, username, created_at) VALUES ('b1', 'ben', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Writer().Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES ('b1', $1, 's2')`, issuer); err != nil {
		t.Fatal(err)
	}
	var nl *useradmin.NotLocalError
	if err := c.run(pw+"\n", "reset-password", "ben"); !errors.As(err, &nl) {
		t.Fatalf("reset for a user with no local identity: %v", err)
	}
}

// token create reports an undeclared scope before an unknown user, as it always has.
func TestCLITokenCreateReportsTheScopeFirst(t *testing.T) {
	c := newCLI(t)
	err := c.run("", "token", "create", "nobody", "--name", "t", "--scope", "nope", "--ttl", "1h")
	var undeclared *useradmin.UndeclaredScopeError
	if !errors.As(err, &undeclared) || err.Error() != `admin: scope "nope" is not declared in roles.yaml` {
		t.Fatalf("err = %v, want the undeclared scope", err)
	}
	if err := c.run("", "token", "create", "nobody", "--name", "t", "--scope", "reports.read", "--ttl", "1h"); !errors.Is(err, identity.ErrNoUser) {
		t.Fatalf("err = %v, want the unknown user", err)
	}
}

func auditOf(t *testing.T, stderr string) map[string]any {
	t.Helper()
	var line map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderr)), &line); err != nil {
		t.Fatalf("stderr %q is not one JSON line: %v", stderr, err)
	}
	return line
}

// A refusal before any user is found is audited too: the outcome, never the username given.
func TestCLIAuditsRefusalsBeforeAUserIsFound(t *testing.T) {
	c := newCLI(t)
	for _, step := range []struct {
		args            []string
		action, outcome string
	}{
		{[]string{"disable", "nobody-here"}, "SetUserDisabled", "not_found"},
		{[]string{"assign", "nobody-here", "reader"}, "AssignRole", "not_found"},
		{[]string{"token", "create", "nobody-here", "--name", "t", "--scope", "nope", "--ttl", "1h"}, "CreateToken", "invalid"},
		{[]string{"token", "create", "nobody-here", "--name", "t", "--scope", "reports.read", "--ttl", "1h"}, "CreateToken", "not_found"},
	} {
		if err := c.run("", step.args...); err == nil {
			t.Fatalf("%v succeeded", step.args)
		}
		if c.stdout.Len() != 0 {
			t.Fatalf("%v: stdout %q", step.args, c.stdout.String())
		}
		line := auditOf(t, c.stderr.String())
		want := map[string]any{"msg": "audit", "actor_kind": "host", "actor_id": "", "action": step.action, "target_id": "", "outcome": step.outcome}
		for k, v := range want {
			if line[k] != v {
				t.Errorf("%v: audit %s = %v, want %v", step.args, k, line[k], v)
			}
		}
		if strings.Contains(c.stderr.String(), "nobody-here") {
			t.Errorf("%v: the audit line names the username given", step.args)
		}
	}
}

// A scope with no permissions grants nothing: the CLI refuses it, as the API does.
func TestCLITokenCreateRefusesAnEmptyScope(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	c := &cli{db: db, rs: rs}
	c.must(t, pw+"\n", "create", "ana", "--role", "admin")
	err := c.run("", "token", "create", "ana", "--name", "t", "--scope", "empty", "--ttl", "1h")
	var empty *useradmin.EmptyScopeError
	if !errors.As(err, &empty) || empty.Scope != "empty" {
		t.Fatalf("err = %v, want the empty scope refused", err)
	}
	if line := auditOf(t, c.stderr.String()); line["outcome"] != "invalid" {
		t.Fatalf("audit %v", line)
	}
	c.must(t, "", "token", "create", "ana", "--name", "t", "--scope", "users.read", "--ttl", "1h")
}
