package useradmin_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

var pw = strings.Repeat("p", 16)

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func create(t *testing.T, db *store.DB, username string, roles ...string) string {
	t.Helper()
	id, err := local.Create(context.Background(), db, username, pw, roles...)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDisableRevokesSessionsAndAccessTokens(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id := create(t, db, "ana")
	tok, _, err := session.NewTokens(db).Create(ctx, id, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Writer().ExecContext(ctx, "INSERT INTO sessions (token_hash, user_id, source, expires_at) VALUES ('h', ?, 'local', 9e9)", id); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.SetDisabled(ctx, db, id, true); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.SetDisabled(ctx, db, id, false); err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewTokens(db).Resolve(ctx, tok); err == nil {
		t.Fatal("an access token survives disable and enable")
	}
	if n := count(t, db, "SELECT count(*) FROM access_tokens") + count(t, db, "SELECT count(*) FROM sessions"); n != 0 {
		t.Fatalf("%d sessions and access tokens after disable", n)
	}
}

func TestUnknownUser(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	for name, err := range map[string]error{
		"disable": useradmin.SetDisabled(ctx, db, "nobody", true),
		"revoke":  useradmin.RevokeRole(ctx, db, "nobody", "reader"),
		"assign":  useradmin.AssignRole(ctx, db, "nobody", "reader"),
		"reset":   useradmin.ResetPassword(ctx, db, "nobody", pw),
		"get":     func() error { _, err := useradmin.Get(ctx, db, "nobody"); return err }(),
	} {
		if !errors.Is(err, identity.ErrNoUser) {
			t.Errorf("%s: err = %v, want ErrNoUser", name, err)
		}
	}
}

// Review focus: no change may leave the users-manage permission without an enabled holder.
func TestLastManagerIsKept(t *testing.T) {
	db, _ := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	ana := create(t, db, "ana", "admin")
	ben := create(t, db, "ben", "reader")

	if err := useradmin.SetDisabled(ctx, db, ana, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("disable the last manager: err = %v", err)
	}
	if err := useradmin.RevokeRole(ctx, db, ana, "admin"); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("revoke the last manager's role: err = %v", err)
	}
	if u, err := useradmin.Get(ctx, db, ana); err != nil || u.Disabled || !slices.Equal(u.Roles, []string{"admin"}) {
		t.Fatalf("a refused change changed the user: %+v, %v", u, err)
	}
	// Changes that leave the manager alone go through.
	if err := useradmin.RevokeRole(ctx, db, ana, "reader"); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.SetDisabled(ctx, db, ben, true); err != nil {
		t.Fatal(err)
	}

	// A second enabled manager makes both changes possible.
	if err := useradmin.AssignRole(ctx, db, ben, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.SetDisabled(ctx, db, ana, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("a disabled second manager counted: err = %v", err)
	}
	if err := useradmin.SetDisabled(ctx, db, ben, false); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.SetDisabled(ctx, db, ana, true); err != nil {
		t.Fatalf("disable with a second manager: %v", err)
	}
	if err := useradmin.SetDisabled(ctx, db, ana, false); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.RevokeRole(ctx, db, ana, "admin"); err != nil {
		t.Fatalf("revoke with a second manager: %v", err)
	}
}

func TestNoManagerAtAllRefusesNothing(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	ana := create(t, db, "ana", "editor")
	if err := useradmin.SetDisabled(ctx, db, ana, true); err != nil {
		t.Fatalf("a role set without the permission refused a disable: %v", err)
	}
}

func TestPasswordResetIsForLocalUsersOnly(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	ana := create(t, db, "ana")
	if _, err := db.Writer().ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES (?, 'https://sso.example.test', 's1')`, ana); err != nil {
		t.Fatal(err)
	}
	var nl *useradmin.NotLocalError
	if err := useradmin.ResetPassword(ctx, db, ana, strings.Repeat("n", 16)); !errors.As(err, &nl) || nl.Source != "https://sso.example.test" {
		t.Fatalf("reset for a directory user: err = %v", err)
	}
	if !strings.Contains(nl.Error(), nl.Source) {
		t.Fatalf("the refusal %q does not name the source", nl.Error())
	}
	users, err := useradmin.List(ctx, db)
	if err != nil || len(users) != 1 || users[0].Source != "https://sso.example.test" {
		t.Fatalf("List = %+v, %v", users, err)
	}
}

func TestCreateTokenNeedsDeclaredScopes(t *testing.T) {
	db, rs := kittest.Open(t)
	ctx := context.Background()
	ana := create(t, db, "ana", "reader")
	var undeclared *useradmin.UndeclaredScopeError
	if _, _, err := useradmin.CreateToken(ctx, db, rs, ana, "t", []string{"reports.read", "nope"}, time.Hour); !errors.As(err, &undeclared) || undeclared.Scope != "nope" {
		t.Fatalf("undeclared scope: err = %v", err)
	}
	tok, id, err := useradmin.CreateToken(ctx, db, rs, ana, "t", []string{"reports.read"}, time.Hour)
	if err != nil || tok == "" || id == "" {
		t.Fatalf("CreateToken = %q, %q, %v", tok, id, err)
	}
}
