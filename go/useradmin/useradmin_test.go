package useradmin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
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
	if _, err := db.Writer().ExecContext(ctx, "INSERT INTO sessions (token_hash, user_id, source, expires_at) VALUES ('h', $1, 'local', 9e9)", id); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, id, true); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, id, false); err != nil {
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
		"disable": useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, "nobody", true),
		"revoke":  useradmin.New(db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, "nobody", "reader"),
		"assign":  useradmin.New(db, acl.RoleSet{}, nil).AssignRole(ctx, useradmin.HostOperator, "nobody", "reader"),
		"reset":   useradmin.New(db, acl.RoleSet{}, nil).ResetPassword(ctx, useradmin.HostOperator, "nobody", pw),
		"get":     func() error { _, err := useradmin.New(db, acl.RoleSet{}, nil).Get(ctx, "nobody"); return err }(),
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

	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ana, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("disable the last manager: err = %v", err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, ana, "admin"); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("revoke the last manager's role: err = %v", err)
	}
	if u, err := useradmin.New(db, acl.RoleSet{}, nil).Get(ctx, ana); err != nil || u.Disabled || !slices.Equal(u.Roles, []string{"admin"}) {
		t.Fatalf("a refused change changed the user: %+v, %v", u, err)
	}
	// Changes that leave the manager alone go through.
	if err := useradmin.New(db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, ana, "reader"); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ben, true); err != nil {
		t.Fatal(err)
	}

	// A second enabled manager makes both changes possible.
	if err := useradmin.New(db, acl.RoleSet{}, nil).AssignRole(ctx, useradmin.HostOperator, ben, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ana, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("a disabled second manager counted: err = %v", err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ben, false); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ana, true); err != nil {
		t.Fatalf("disable with a second manager: %v", err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ana, false); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, ana, "admin"); err != nil {
		t.Fatalf("revoke with a second manager: %v", err)
	}
}

func TestNoManagerAtAllRefusesNothing(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	ana := create(t, db, "ana", "editor")
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ana, true); err != nil {
		t.Fatalf("a role set without the permission refused a disable: %v", err)
	}
}

// directoryUser adds a user whose only identity comes from issuer, as a directory source would.
func directoryUser(t *testing.T, db *store.DB, username, issuer string) string {
	t.Helper()
	id, err := identity.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	w := db.Writer()
	if _, err := w.Exec(`INSERT INTO users (id, username, created_at) VALUES ($1, $2, 0)`, id, username); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, $3)`, id, issuer, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A reset needs a local identity, and only that: a linked directory identity does not stop it.
func TestPasswordResetNeedsALocalIdentity(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	admin := useradmin.New(db, acl.RoleSet{}, nil)
	const issuer = "https://sso.example.test"
	ana := create(t, db, "ana")
	if _, err := db.Writer().ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, 's1')`, ana, issuer); err != nil {
		t.Fatal(err)
	}
	next := strings.Repeat("n", 16)
	if err := admin.ResetPassword(ctx, useradmin.HostOperator, ana, next); err != nil {
		t.Fatalf("reset for a local user with a linked directory identity: %v", err)
	}
	if _, err := local.NewSource(db).Authenticate(ctx, "ana", next); err != nil {
		t.Fatalf("the reset password does not work: %v", err)
	}

	ben := directoryUser(t, db, "ben", issuer)
	var nl *useradmin.NotLocalError
	if err := admin.ResetPassword(ctx, useradmin.HostOperator, ben, next); !errors.As(err, &nl) || nl.Source != issuer {
		t.Fatalf("reset for a user with no local identity: err = %v", err)
	}
	if !strings.Contains(nl.Error(), issuer) {
		t.Fatalf("the refusal %q does not name the source", nl.Error())
	}
	users, err := admin.List(ctx)
	if err != nil || len(users) != 2 || users[0].Source != issuer || users[1].Source != issuer {
		t.Fatalf("List = %+v, %v", users, err)
	}
}

type auditLine struct {
	Msg       string `json:"msg"`
	ActorKind string `json:"actor_kind"`
	Actor     string `json:"actor_id"`
	Action    string `json:"action"`
	Target    string `json:"target_id"`
	Outcome   string `json:"outcome"`
}

// Each operation writes one audit line with ids only.
func TestEveryOperationWritesOneAuditLine(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	var logs bytes.Buffer
	admin := useradmin.New(db, rs, slog.New(slog.NewJSONHandler(&logs, nil)))
	host := useradmin.HostOperator
	secret := strings.Repeat("audit-secret-", 2)
	ana, err := admin.CreateUser(ctx, host, "ana", secret, "admin")
	if err != nil {
		t.Fatal(err)
	}
	_ = admin.AssignRole(ctx, host, ana, "reader")
	_ = admin.RevokeRole(ctx, host, ana, "reader")
	_ = admin.Grant(ctx, host, ana, "report", "r1", "reader")
	_ = admin.Ungrant(ctx, host, ana, "report", "r1", "reader")
	_ = admin.ResetPassword(ctx, host, ana, secret+"-new")
	_ = admin.SetDisabled(ctx, host, ana, true)
	tok, id, err := admin.CreateToken(ctx, useradmin.UserActor(ana), ana, "t", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_ = admin.RevokeToken(ctx, useradmin.UserActor(ana), ana, id)
	_ = admin.SetDisabled(ctx, host, "nobody", true)

	line := func(kind, actor, action, target, outcome string) auditLine {
		return auditLine{"audit", kind, actor, action, target, outcome}
	}
	want := []auditLine{
		line("host", "", "CreateUser", ana, "ok"),
		line("host", "", "AssignRole", ana, "ok"),
		line("host", "", "RevokeRole", ana, "ok"),
		line("host", "", "Grant", ana, "ok"),
		line("host", "", "Ungrant", ana, "ok"),
		line("host", "", "ResetPassword", ana, "ok"),
		line("host", "", "SetUserDisabled", ana, "last_manager"),
		line("user", ana, "CreateToken", id, "ok"),
		line("user", ana, "RevokeToken", id, "ok"),
		line("host", "", "SetUserDisabled", "nobody", "not_found"),
	}
	var got []auditLine
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var a auditLine
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			t.Fatal(err)
		}
		got = append(got, a)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("audit lines\n got %+v\nwant %+v", got, want)
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), tok) {
		t.Fatal("an audit line carries a password or a token")
	}
}

func TestCreateTokenNeedsDeclaredScopes(t *testing.T) {
	db, rs := kittest.Open(t)
	ctx := context.Background()
	ana := create(t, db, "ana", "reader")
	var undeclared *useradmin.UndeclaredScopeError
	if _, _, err := useradmin.New(db, rs, nil).CreateToken(ctx, useradmin.HostOperator, ana, "t", []string{"reports.read", "nope"}, time.Hour); !errors.As(err, &undeclared) || undeclared.Scope != "nope" {
		t.Fatalf("undeclared scope: err = %v", err)
	}
	tok, id, err := useradmin.New(db, rs, nil).CreateToken(ctx, useradmin.HostOperator, ana, "t", []string{"reports.read"}, time.Hour)
	if err != nil || tok == "" || id == "" {
		t.Fatalf("CreateToken = %q, %q, %v", tok, id, err)
	}
}

// TestExternalIdentityOperations: creating an external-only user, linking one and provisioning are
// audited; linking the last manager to a directory is refused as the other lock-outs are.
func TestExternalIdentityOperations(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	var logs bytes.Buffer
	admin := useradmin.New(db, rs, slog.New(slog.NewJSONHandler(&logs, nil)))
	host := useradmin.HostOperator
	const iss = "https://sso.example.test"
	ana := create(t, db, "ana", "admin")
	cy, err := admin.CreateExternalUser(ctx, host, "cy", iss, "s-cy")
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.LinkIdentity(ctx, host, ana, iss, "s-ana"); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("linking the last manager: %v", err)
	}
	bo := create(t, db, "bo", "admin")
	if err := admin.LinkIdentity(ctx, host, ana, iss, "s-ana"); err != nil {
		t.Fatal(err)
	}
	if err := admin.LinkIdentity(ctx, host, bo, iss, "s-ana"); !errors.Is(err, identity.ErrIdentityTaken) {
		t.Fatalf("a second holder: %v", err)
	}
	if _, err := admin.CreateExternalUser(ctx, host, "bo", iss, "s-new"); !errors.Is(err, identity.ErrLinkRequired) {
		t.Fatalf("a taken username: %v", err)
	}
	got, err := admin.Admit(ctx, identity.Result{Issuer: iss, Subject: "s-cy", Username: "cy", Groups: []string{"t-reader"}}, "t-", identity.ProvisionAccounts, false)
	if err != nil || got.ID != cy {
		t.Fatalf("admission of an existing identity: %+v, %v", got, err)
	}
	dee, err := admin.Admit(ctx, identity.Result{Issuer: iss, Subject: "s-dee", Username: "dee", Groups: []string{"t-reader"}}, "t-", "", false)
	if err != nil || !dee.Created {
		t.Fatalf("first use with a role group: %+v, %v", dee, err)
	}
	if _, err := admin.Admit(ctx, identity.Result{Issuer: iss, Subject: "s-eve", Username: "eve", Groups: []string{"u-reader"}}, "t-", "", false); !errors.Is(err, identity.ErrNoRole) {
		t.Fatalf("first use with another tenant's group: %v", err)
	}
	if roles, err := acl.UserRoles(ctx, db, ana); err != nil || len(roles) != 0 {
		t.Fatalf("a linked user keeps assigned roles: %v, %v", roles, err)
	}
	line := func(kind, action, target, outcome string) auditLine {
		return auditLine{"audit", kind, "", action, target, outcome}
	}
	want := []auditLine{
		line("host", "CreateExternalUser", cy, "ok"),
		line("host", "LinkIdentity", ana, "last_manager"),
		line("host", "LinkIdentity", ana, "ok"),
		line("host", "LinkIdentity", bo, "exists"),
		line("host", "CreateExternalUser", "", "exists"),
		line("issuer", "ProvisionUser", dee.ID, "ok"),
		line("issuer", "ProvisionUser", "", "no_role"),
	}
	var lines []auditLine
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var a auditLine
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, a)
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("audit lines\n got %+v\nwant %+v", lines, want)
	}
}

// signIn admits a directory user as a sign-in through the provider holding groups does.
func signIn(t *testing.T, admin *useradmin.Admin, sub string, groups ...string) string {
	t.Helper()
	a, err := admin.Admit(context.Background(), identity.Result{Issuer: "https://sso.example.test", Subject: sub, Username: sub,
		Groups: groups}, "t-", identity.ProvisionAccounts, true)
	if err != nil {
		t.Fatalf("sign-in of %s: %v", sub, err)
	}
	return a.ID
}

// TestDirectoryManagersCountForTheGuard: a directory user whose groups gave a managing role at their last sign-in
// is a manager to the lock-out guard, so the count is never zero only because the managers are directory users.
func TestDirectoryManagersCountForTheGuard(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	admin := useradmin.New(db, rs, nil)
	host := useradmin.HostOperator
	dm := signIn(t, admin, "dm", "t-admin")
	ana := create(t, db, "ana", "admin")
	if err := admin.SetDisabled(ctx, host, ana, true); err != nil {
		t.Fatalf("disabling a local manager beside a directory one: %v", err)
	}
	if err := admin.SetDisabled(ctx, host, dm, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("disabling the last manager, a directory user: %v", err)
	}
	dn := signIn(t, admin, "dn", "t-admin", "t-reader")
	if err := admin.SetDisabled(ctx, host, dm, true); err != nil {
		t.Fatalf("disabling one of two directory managers: %v", err)
	}
	// The directory decides: a sign-in without the group is never refused, even when it leaves no manager.
	signIn(t, admin, "dn", "t-reader")
	if roles, err := acl.UserRoles(ctx, db, dn); err != nil || !slices.Equal(roles, []string{"reader"}) {
		t.Fatalf("roles after the group was removed: %v, %v", roles, err)
	}
	// A disabled user stays refused whatever the directory says.
	if _, err := admin.Admit(ctx, identity.Result{Issuer: "https://sso.example.test", Subject: "dm", Username: "dm",
		Groups: []string{"t-admin"}}, "t-", identity.ProvisionAccounts, true); !errors.Is(err, identity.ErrDisabled) {
		t.Fatalf("a disabled directory manager signed in: %v", err)
	}
}

// TestLinkSignedIn: the signed-in user takes the identity they just proved, with the roles its groups map to;
// the guard counts those roles, and a person holding no role group is refused, changing nothing.
func TestLinkSignedIn(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	admin := useradmin.New(db, rs, nil)
	const iss = "https://sso.example.test"
	ana := create(t, db, "ana", "admin")
	res := func(sub string, groups ...string) identity.Result {
		return identity.Result{Issuer: iss, Subject: sub, Username: "whatever", Groups: groups}
	}
	if err := admin.LinkSignedIn(ctx, ana, res("s-ana", "u-admin"), "t-"); !errors.Is(err, identity.ErrNoRole) {
		t.Fatalf("no role group: %v", err)
	}
	if err := admin.LinkSignedIn(ctx, ana, res("s-ana", "t-reader"), "t-"); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("the last manager linking without the managing group: %v", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identities WHERE issuer = $1`, iss); n != 0 {
		t.Fatalf("a refused link wrote %d identities", n)
	}
	if err := admin.LinkSignedIn(ctx, ana, res("s-ana", "t-admin", "t-reader"), "t-"); err != nil {
		t.Fatalf("the last manager linking with the managing group: %v", err)
	}
	if roles, err := acl.UserRoles(ctx, db, ana); err != nil || !slices.Equal(roles, []string{"admin", "reader"}) {
		t.Fatalf("roles after linking: %v, %v", roles, err)
	}
	bo := create(t, db, "bo", "reader")
	if err := admin.LinkSignedIn(ctx, bo, res("s-ana", "t-reader"), "t-"); !errors.Is(err, identity.ErrIdentityTaken) {
		t.Fatalf("another user's identity: %v", err)
	}
	if err := admin.LinkSignedIn(ctx, ana, res("s-other", "t-admin"), "t-"); !errors.Is(err, identity.ErrAlreadyLinked) {
		t.Fatalf("a second identity from the same issuer: %v", err)
	}
}

// TestWithoutLocalSignInOnlyDirectoryManagersCount: without password sign-in a local manager counts for nothing, so
// the last directory administrator cannot be disabled; a second one lets it.
func TestWithoutLocalSignInOnlyDirectoryManagersCount(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	admin := useradmin.New(db, rs, nil, useradmin.WithoutLocalSignIn())
	host := useradmin.HostOperator
	create(t, db, "ana", "admin")
	dm := signIn(t, admin, "dm", "t-admin")
	if err := admin.SetDisabled(ctx, host, dm, true); !errors.Is(err, useradmin.ErrLastManager) {
		t.Fatalf("disabling the last directory administrator beside a local one: %v", err)
	}
	signIn(t, admin, "dn", "t-admin")
	if err := admin.SetDisabled(ctx, host, dm, true); err != nil {
		t.Fatalf("disabling one of two directory administrators: %v", err)
	}
	// With password sign-in available, the local administrator counts.
	both := useradmin.New(db, rs, nil)
	dn, err := identity.FindUser(ctx, db, identity.Result{Issuer: "https://sso.example.test", Subject: "dn"})
	if err != nil {
		t.Fatal(err)
	}
	if err := both.SetDisabled(ctx, host, dn, true); err != nil {
		t.Fatalf("with password sign-in, the local administrator remains: %v", err)
	}
}

// TestRefusedHolderIsAuditedByID: a holder refused for holding no role group is named in the audit line.
func TestRefusedHolderIsAuditedByID(t *testing.T) {
	db, rs := kittest.OpenWith(t, kittest.AdminRolesYAML)
	var logs bytes.Buffer
	admin := useradmin.New(db, rs, slog.New(slog.NewJSONHandler(&logs, nil)))
	id := signIn(t, admin, "dm", "t-reader")
	logs.Reset()
	_, err := admin.Admit(context.Background(), identity.Result{Issuer: "https://sso.example.test", Subject: "dm", Username: "dm",
		Groups: []string{"u-reader"}}, "t-", identity.ProvisionAccounts, true)
	if !errors.Is(err, identity.ErrNoRole) {
		t.Fatalf("err %v, want ErrNoRole", err)
	}
	var l auditLine
	if err := json.Unmarshal(logs.Bytes(), &l); err != nil {
		t.Fatalf("%v: %q", err, logs.String())
	}
	if l.Action != "ProvisionUser" || l.Target != id || l.Outcome != "no_role" {
		t.Fatalf("audit line %+v, want ProvisionUser of %s refused no_role", l, id)
	}
}
