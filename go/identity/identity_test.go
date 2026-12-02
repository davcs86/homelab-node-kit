package identity_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

func count(t *testing.T, db *store.DB, table string) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// admit provisions res as a sign-in holding the role reader would, under the default setting.
func admit(ctx context.Context, db *store.DB, res identity.Result) (string, error) {
	a, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"reader"}})
	return a.ID, err
}

func TestDirectoryLoginCollidingWithLocalUsernameIsRefused(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ana", "ANA"} {
		_, err := identity.FindUser(ctx, db, identity.Result{Issuer: "https://sso.example.test", Subject: "sub-1", Username: name})
		if !errors.Is(err, identity.ErrLinkRequired) {
			t.Fatalf("%s: err = %v, want ErrLinkRequired", name, err)
		}
	}
	if u, i := count(t, db, "users"), count(t, db, "identities"); u != 1 || i != 1 {
		t.Fatalf("refused login wrote rows: %d users, %d identities", u, i)
	}
}

func TestFindUserByIssuerAndSubjectOnly(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	res, err := local.NewSource(db).Authenticate(ctx, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	got, err := identity.FindUser(ctx, db, res)
	if err != nil || got != id {
		t.Fatalf("FindUser = %q, %v; want %q", got, err, id)
	}
	// A local result naming the username but not the identity finds nobody.
	if _, err := identity.FindUser(ctx, db, identity.Result{Issuer: identity.LocalIssuer, Subject: "ana", Username: "ana"}); err == nil {
		t.Fatal("found a user by username")
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, id, true); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.FindUser(ctx, db, res); !errors.Is(err, identity.ErrDisabled) {
		t.Fatalf("disabled user: err = %v", err)
	}
}

const extIssuer = "https://sso.example.test"

func TestParseExternalAccounts(t *testing.T) {
	for in, want := range map[string]identity.ExternalAccounts{"": identity.ProvisionAccounts, "provision": identity.ProvisionAccounts, "existing": identity.ExistingAccounts} {
		if got, err := identity.ParseExternalAccounts(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	if _, err := identity.ParseExternalAccounts("secret-ish"); err == nil || strings.Contains(err.Error(), "secret-ish") {
		t.Fatalf("err %v", err)
	}
}

// TestAdmitCreatesOneUserUnderConcurrentFirstUse: first uses race; one user and one identity result.
func TestAdmitCreatesOneUserUnderConcurrentFirstUse(t *testing.T) {
	db, _ := kittest.Open(t)
	res := identity.Result{Issuer: extIssuer, Subject: "sub-1", Username: "ana"}
	ids := make([]string, 16)
	errs := make([]error, 16)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() { ids[i], errs[i] = admit(context.Background(), db, res) })
	}
	wg.Wait()
	for i := range ids {
		if errs[i] != nil || ids[i] != ids[0] || ids[0] == "" {
			t.Fatalf("call %d: id %q (first %q), err %v", i, ids[i], ids[0], errs[i])
		}
	}
	if u, i := count(t, db, "users"), count(t, db, "identities"); u != 1 || i != 1 {
		t.Fatalf("%d users, %d identities", u, i)
	}
}

func TestAdmitRefusals(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		res  identity.Result
		want error
	}{
		"username of a local user": {identity.Result{Issuer: extIssuer, Subject: "s1", Username: "ANA"}, identity.ErrLinkRequired},
		"no username":              {identity.Result{Issuer: extIssuer, Subject: "s2"}, identity.ErrNoUsername},
	} {
		if _, err := admit(ctx, db, c.res); !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", name, err, c.want)
		}
	}
	if _, err := admit(ctx, db, identity.Result{Issuer: identity.LocalIssuer, Subject: "s3", Username: "bo"}); err == nil {
		t.Error("the local issuer provisioned a user")
	}
	if u, i := count(t, db, "users"), count(t, db, "identities"); u != 1 || i != 1 {
		t.Fatalf("refusals wrote rows: %d users, %d identities", u, i)
	}
	res := identity.Result{Issuer: extIssuer, Subject: "s4", Username: "bo"}
	id, err := admit(ctx, db, res)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Writer().Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := admit(ctx, db, res); !errors.Is(err, identity.ErrDisabled) {
		t.Fatalf("disabled user: err %v", err)
	}
	if u, err := identity.Lookup(ctx, db, id); err != nil || !u.Disabled || count(t, db, "users") != 2 {
		t.Fatalf("the disabled user was changed or duplicated: %+v, %v", u, err)
	}
}

func TestCreateExternalAndLink(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := identity.CreateExternal(ctx, db, "cy", extIssuer, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := identity.Lookup(ctx, db, id); err != nil || u.Source != extIssuer {
		t.Fatalf("%+v, %v", u, err)
	}
	if _, err := identity.CreateExternal(ctx, db, "cy2", extIssuer, "s1"); !errors.Is(err, identity.ErrIdentityTaken) {
		t.Fatalf("second holder: %v", err)
	}
	if _, err := identity.CreateExternal(ctx, db, "cy3", identity.LocalIssuer, "x"); !errors.Is(err, identity.ErrLocalIssuer) {
		t.Fatalf("local issuer: %v", err)
	}
	if got, err := identity.FindUser(ctx, db, identity.Result{Issuer: extIssuer, Subject: "s1"}); err != nil || got != id {
		t.Fatalf("FindUser %q, %v", got, err)
	}
}

// TestExternalUsernamesFollowTheLocalPattern: an issuer's username is lowercased and must then match the
// local username pattern; nothing is trimmed or rewritten, and a refusal writes nothing.
func TestExternalUsernamesFollowTheLocalPattern(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{" ana", "ana ", "a na", "a/na", strings.Repeat("b", 65), "anä", "", "\u212Aay", "\u0130ana"} {
		_, err := admit(ctx, db, identity.Result{Issuer: extIssuer, Subject: "s-" + name, Username: name})
		if !errors.Is(err, identity.ErrUsernameFormat) && !(name == "" && errors.Is(err, identity.ErrNoUsername)) {
			t.Errorf("provision %q: err %v", name, err)
		}
		if _, err := identity.CreateExternal(ctx, db, name, extIssuer, "c-"+name); err == nil {
			t.Errorf("create-external %q succeeded", name)
		}
	}
	if _, err := admit(ctx, db, identity.Result{Issuer: extIssuer, Subject: "s-upper", Username: "ANA"}); !errors.Is(err, identity.ErrLinkRequired) {
		t.Errorf("ANA beside local ana: %v", err)
	}
	if u, i := count(t, db, "users"), count(t, db, "identities"); u != 1 || i != 1 {
		t.Fatalf("refusals wrote rows: %d users, %d identities", u, i)
	}
	id, err := admit(ctx, db, identity.Result{Issuer: extIssuer, Subject: "s-bo", Username: "Bo.Smith"})
	if err != nil {
		t.Fatal(err)
	}
	if u, err := identity.Lookup(ctx, db, id); err != nil || u.Username != "bo.smith" {
		t.Fatalf("stored %+v, %v; want the lowercased name", u, err)
	}
}

// TestLocalUsernamesRefuseNonASCII: the local path never changes case, so a folded letter cannot pass.
func TestLocalUsernamesRefuseNonASCII(t *testing.T) {
	db, _ := kittest.Open(t)
	for _, name := range []string{"Kay", "İana", "Kay"} {
		if _, err := local.Create(context.Background(), db, name, strings.Repeat("p", 16)); !errors.Is(err, local.ErrUsernameFormat) {
			t.Errorf("%q: err %v", name, err)
		}
	}
	if n := count(t, db, "users"); n != 0 {
		t.Fatalf("%d users", n)
	}
}

// TestUsernamesAreUniqueIgnoringASCIICase holds on any server collation: the PostgreSQL test server's is tr-TR.
func TestUsernamesAreUniqueIgnoringASCIICase(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := local.Create(ctx, db, "ivan", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Writer().ExecContext(ctx, `INSERT INTO users (id, username, created_at) VALUES ('x', 'IVAN', 0)`); err == nil {
		t.Fatal("the database accepted IVAN beside ivan")
	}
	for _, name := range []string{"IVAN", "Ivan", "ivan"} {
		if got, err := identity.UserID(ctx, db, name); err != nil || got != id {
			t.Errorf("UserID(%q) = %q, %v; want ivan's id", name, got, err)
		}
	}
	// Only A to Z fold: dotless and dotted capital I, and the Kelvin sign, name nobody here.
	for _, name := range []string{"ıvan", "İvan", "Kivan"} {
		if _, err := identity.UserID(ctx, db, name); !errors.Is(err, identity.ErrNoUser) {
			t.Errorf("UserID(%q): %v, want ErrNoUser", name, err)
		}
	}
	if _, err := identity.FindUser(ctx, db, identity.Result{Issuer: extIssuer, Subject: "s", Username: "IVAN"}); !errors.Is(err, identity.ErrLinkRequired) {
		t.Errorf("a directory IVAN beside local ivan: %v, want ErrLinkRequired", err)
	}
}

func TestConcurrentCreatesOfOneUsernameMakeOneUser(t *testing.T) {
	db, _ := kittest.Open(t)
	const n = 8
	locals, external := make([]error, n), make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { <-start; _, locals[i] = local.Create(context.Background(), db, "ana", strings.Repeat("p", 16)) })
		wg.Go(func() {
			<-start
			_, external[i] = identity.CreateExternal(context.Background(), db, "ANA", extIssuer, "sub-"+strings.Repeat("x", i+1))
		})
	}
	close(start)
	wg.Wait()
	created := 0
	for i := range n {
		switch {
		case locals[i] == nil:
			created++
		case !errors.Is(locals[i], local.ErrUsernameTaken):
			t.Errorf("local create %d: %v, want ErrUsernameTaken", i, locals[i])
		}
		switch {
		case external[i] == nil:
			created++
		case !errors.Is(external[i], identity.ErrLinkRequired):
			t.Errorf("external create %d: %v, want ErrLinkRequired", i, external[i])
		}
	}
	if created != 1 || count(t, db, "users") != 1 {
		t.Fatalf("%d creates succeeded, %d users; want 1", created, count(t, db, "users"))
	}
}

// TestAdmitNeedsARoleToCreate: with provision, a person holding none of the tenant's role groups gets no
// account and nothing is written; with existing, nobody unlinked does. A holder is admitted with no role.
func TestAdmitNeedsARoleToCreate(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	res := identity.Result{Issuer: extIssuer, Subject: "s1", Username: "ana"}
	if _, err := identity.Admit(ctx, db, identity.Admission{Result: res}); !errors.Is(err, identity.ErrNoRole) {
		t.Fatalf("no role: err %v, want ErrNoRole", err)
	}
	if _, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"reader"}, Accounts: identity.ExistingAccounts}); !errors.Is(err, identity.ErrNotLinked) {
		t.Fatalf("existing: err %v, want ErrNotLinked", err)
	}
	if u, i, r := count(t, db, "users"), count(t, db, "identities"), count(t, db, "directory_roles"); u != 0 || i != 0 || r != 0 {
		t.Fatalf("refusals wrote rows: %d users, %d identities, %d directory roles", u, i, r)
	}
	a, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"reader"}})
	if err != nil || !a.Created || a.Username != "ana" {
		t.Fatalf("first sign-in: %+v, %v", a, err)
	}
	again, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"reader"}, Accounts: identity.ExistingAccounts})
	if err != nil || again.ID != a.ID || again.Created {
		t.Fatalf("holder: %+v, %v", again, err)
	}
	// A holder whose groups now give no role is refused, on either path, and their recorded roles are cleared.
	for _, record := range []bool{true, false} {
		if _, err := db.Writer().Exec(`INSERT INTO directory_roles (user_id, role) VALUES ($1, 'reader') ON CONFLICT DO NOTHING`, a.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := identity.Admit(ctx, db, identity.Admission{Result: res, Record: record}); !errors.Is(err, identity.ErrNoRole) {
			t.Fatalf("record %t: holder with no role: %v, want ErrNoRole", record, err)
		}
		if r := count(t, db, "directory_roles"); r != 0 {
			t.Fatalf("record %t: %d directory roles left", record, r)
		}
	}
	if u := count(t, db, "users"); u != 1 {
		t.Fatalf("%d users", u)
	}
}

// TestAdmitRecordsDirectoryRolesOnlyWhenAsked: a sign-in records the roles the groups map to now, replacing the
// earlier ones; a call that does not record leaves them.
func TestAdmitRecordsDirectoryRolesOnlyWhenAsked(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	res := identity.Result{Issuer: extIssuer, Subject: "s1", Username: "ana"}
	a, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"editor", "reader"}, Record: true})
	if err != nil {
		t.Fatal(err)
	}
	roles := func() []string {
		t.Helper()
		r, err := acl.UserRoles(ctx, db, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if got := roles(); strings.Join(got, ",") != "editor,reader" {
		t.Fatalf("after first sign-in: %v", got)
	}
	if _, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	if got := roles(); strings.Join(got, ",") != "editor,reader" {
		t.Fatalf("a call that does not record changed them: %v", got)
	}
	if _, err := identity.Admit(ctx, db, identity.Admission{Result: res, Roles: []string{"reader"}, Record: true}); err != nil {
		t.Fatal(err)
	}
	if got := roles(); strings.Join(got, ",") != "reader" {
		t.Fatalf("after a sign-in without the editor group: %v", got)
	}
}
