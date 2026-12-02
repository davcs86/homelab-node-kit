// Package kittest opens a migrated database for the kit's own tests, on each driver in turn.
package kittest

import (
	"context"
	"fmt"
	"os"
	"testing"
	"testing/fstest"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/migrate/kit"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/store/storetest"
)

// Drivers is the table of drivers every package calling Main runs its whole suite on, in order.
var Drivers = []string{"sqlite", "postgres"}

var driver = Drivers[0]

// Driver is the driver of the pass now running.
func Driver() string { return driver }

// Main runs the package's tests once per driver in Drivers; TestMain calls os.Exit(kittest.Main(m)). A
// PostgreSQL pass without a server is skipped, saying so, or fails under CI (storetest.PostgresServer).
func Main(m *testing.M) int {
	code := 0
	for _, d := range Drivers {
		driver = d
		if _, missing, required := storetest.PostgresServer(); d == "postgres" && missing != "" {
			fmt.Fprintf(os.Stderr, "kittest: driver %s: %s\n", d, missing)
			if required {
				code = 1
			}
			continue
		}
		fmt.Fprintf(os.Stderr, "kittest: driver %s\n", d)
		if c := m.Run(); c != 0 {
			code = c
		}
	}
	return code
}

// RolesYAML is the roles file the kit's tests use, matching the reference service's permissions.
const RolesYAML = `roles:
  reader: [report:read]
  editor: [report:read, report:write]
scopes:
  reports.read: [report:read]
  reports.write: [report:read, report:write]
services:
  billing: [report:read]
`

// AdminRolesYAML adds to RolesYAML a role and a scope with the kit's user-administration permissions, and
// gives the internal service the manage permission, which the admin services must still refuse it.
const AdminRolesYAML = `roles:
  reader: [report:read]
  editor: [report:read, report:write]
  admin: [nodekit_users:read, nodekit_users:manage, report:read]
scopes:
  reports.read: [report:read]
  reports.write: [report:read, report:write]
  users.read: [nodekit_users:read]
  users.manage: [nodekit_users:read, nodekit_users:manage]
  empty: []
services:
  billing: [report:read]
  internal: [nodekit_users:read, nodekit_users:manage]
`

// Roles parses yaml as acl/roles.yaml.
func Roles(t testing.TB, yaml string) acl.RoleSet {
	t.Helper()
	rs, err := acl.LoadRoles(fstest.MapFS{"acl/roles.yaml": {Data: []byte(yaml)}}, "acl/roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Open returns a new database of the pass's driver with the kit stream and RolesYAML applied.
func Open(t testing.TB) (*store.DB, acl.RoleSet) {
	t.Helper()
	return OpenWith(t, RolesYAML)
}

// OpenWith is Open with yaml as roles.yaml.
func OpenWith(t testing.TB, yaml string) (*store.DB, acl.RoleSet) {
	t.Helper()
	db := storetest.Open(t, driver)
	rs := Roles(t, yaml)
	Migrate(t, db, rs)
	return db, rs
}

// Migrate runs the kit stream and a tenant stream holding one role migration per set, in order.
func Migrate(t testing.TB, db *store.DB, sets ...acl.RoleSet) {
	t.Helper()
	ks, err := kit.Stream(db.Dialect())
	if err != nil {
		t.Fatal(err)
	}
	tenant := fstest.MapFS{}
	for i, rs := range sets {
		tenant[fmt.Sprintf("%04d_roles.sql", i+1)] = &fstest.MapFile{Data: []byte(rs.Migration(db.Dialect()))}
	}
	ts := migrate.Stream{Name: "tenant", FS: tenant, Dialect: db.Dialect()}
	if err := migrate.Run(context.Background(), db, ks, ts); err != nil {
		t.Fatal(err)
	}
}
