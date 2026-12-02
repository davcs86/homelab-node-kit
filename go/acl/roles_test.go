package acl_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/store"
)

func load(yaml string) (acl.RoleSet, error) {
	return acl.LoadRoles(fstest.MapFS{"acl/roles.yaml": {Data: []byte(yaml)}}, "acl/roles.yaml")
}

func TestLoadRolesRefusesBadFiles(t *testing.T) {
	for name, yaml := range map[string]string{
		"no roles":           "roles: {}\n",
		"unknown key":        "roles: {a: [x:read]}\nextra: {}\n",
		"bad role name":      "roles: {\"a'; DROP TABLE users; --\": [x:read]}\n",
		"bad permission":     "roles: {a: [\"x:read'\"]}\n",
		"permission no verb": "roles: {a: [report]}\n",
		"bad scope name":     "roles: {a: [x:read]}\nscopes: {\"A B\": [x:read]}\n",
		"bad service perm":   "roles: {a: [x:read]}\nservices: {billing: [nope]}\n",
		"duplicate perm":     "roles: {a: [x:read, x:read]}\n",
		"not yaml":           "roles: [\n",
	} {
		if _, err := load(yaml); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := acl.LoadRoles(fstest.MapFS{}, "acl/roles.yaml"); err == nil {
		t.Error("missing file accepted")
	}
}

func TestLoadRolesReadsAllSections(t *testing.T) {
	rs := kittest.Roles(t, kittest.RolesYAML)
	if !rs.HasScope("reports.read") || rs.HasScope("reports.admin") {
		t.Fatal("scopes not read")
	}
	m := rs.Migration("sqlite")
	for _, want := range []string{"'reader'", "'editor'", "'report:write'"} {
		if !strings.Contains(m, want) {
			t.Errorf("migration lacks %s:\n%s", want, m)
		}
	}
}

func TestPermissionsAreTheRolesUnionNarrowedByScopes(t *testing.T) {
	rs := kittest.Roles(t, kittest.RolesYAML)
	for _, tc := range []struct {
		roles, scopes, want []string
	}{
		{nil, nil, []string{}},
		{[]string{"reader", "editor"}, nil, []string{"report:read", "report:write"}},
		{[]string{"editor"}, []string{"reports.read"}, []string{"report:read"}},
		{[]string{"unknown"}, nil, []string{}},
	} {
		if got := rs.Permissions(tc.roles, tc.scopes); !slices.Equal(got, tc.want) {
			t.Errorf("roles %v scopes %v: got %v, want %v", tc.roles, tc.scopes, got, tc.want)
		}
	}
}

func rows(t *testing.T, db *store.DB, q string, args ...any) []string {
	t.Helper()
	r, err := db.Reader().QueryContext(context.Background(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []string
	for r.Next() {
		var s string
		if err := r.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := r.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func newUser(t *testing.T, db *store.DB, username string) string {
	t.Helper()
	id, err := local.Create(context.Background(), db, username, strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRoleMigrationIsIdempotentAndKeepsAssignments(t *testing.T) {
	ctx := context.Background()
	db, rs := kittest.Open(t)
	u := newUser(t, db, "ana")
	for _, r := range []string{"reader", "editor"} {
		if err := acl.Assign(ctx, db, u, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := acl.Grant(ctx, db, u, "report", "r1", "editor"); err != nil {
		t.Fatal(err)
	}

	// editor loses write and reader is removed; a new role appears.
	next := kittest.Roles(t, "roles:\n  editor: [report:read]\n  auditor: [audit:read]\n")
	kittest.Migrate(t, db, rs, next)
	if _, err := db.Writer().ExecContext(ctx, next.Migration(db.Dialect())); err != nil {
		t.Fatalf("re-running the role migration: %v", err)
	}

	if got := rows(t, db, "SELECT name FROM roles ORDER BY name"); !slices.Equal(got, []string{"auditor", "editor"}) {
		t.Errorf("roles = %v", got)
	}
	if got := rows(t, db, "SELECT role || '=' || permission FROM role_permissions ORDER BY 1"); !slices.Equal(got, []string{"auditor=audit:read", "editor=report:read"}) {
		t.Errorf("role permissions = %v", got)
	}
	if got := rows(t, db, "SELECT role FROM assignments WHERE user_id = $1", u); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("assignments = %v, want the kept role only", got)
	}
	if got := rows(t, db, "SELECT role FROM grants WHERE user_id = $1", u); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("grants = %v", got)
	}
}

func TestAssignRefusesUnknownRole(t *testing.T) {
	db, _ := kittest.Open(t)
	u := newUser(t, db, "ana")
	if err := acl.Assign(context.Background(), db, u, "owner"); err == nil {
		t.Fatal("unknown role assigned")
	}
	if err := acl.Grant(context.Background(), db, u, "report", "r1", "owner"); err == nil {
		t.Fatal("unknown role granted")
	}
}

// TestGroupRoles: only groups named <prefix><role> for a role in the set map; others are ignored.
func TestGroupRoles(t *testing.T) {
	rs := kittest.Roles(t, kittest.RolesYAML)
	got := rs.GroupRoles("ref-", []string{"ref-reader", "other-editor", "ref-", "ref-nope", "editor", "ref-editor", "ref-reader", "REF-editor"})
	if !slices.Equal(got, []string{"editor", "reader"}) {
		t.Fatalf("GroupRoles = %v, want [editor reader]", got)
	}
	if got := rs.GroupRoles("ref-", nil); len(got) != 0 {
		t.Fatalf("GroupRoles(no groups) = %v", got)
	}
	// Alone, another tenant's groups, a group named like a bare role and the tenant's access group grant nothing.
	if got := rs.GroupRoles("ref-", []string{"other-editor", "other-ref-reader", "reader", "ref", "xref-reader"}); len(got) != 0 {
		t.Fatalf("GroupRoles(other groups only) = %v", got)
	}
}
