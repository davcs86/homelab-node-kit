package admincli_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/identity"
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
	if _, err := c.db.Writer().Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES (?, ?, 's1')`, ana, issuer); err != nil {
		t.Fatal(err)
	}
	c.must(t, pw+"-2\n", "reset-password", "ana")
	if err := c.login(t, "ana", pw+"-2"); err != nil {
		t.Fatalf("the reset password does not work: %v", err)
	}
	if _, err := c.db.Writer().Exec(`INSERT INTO users (id, username, created_at) VALUES ('b1', 'ben', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Writer().Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES ('b1', ?, 's2')`, issuer); err != nil {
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
