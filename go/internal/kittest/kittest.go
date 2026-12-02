// Package kittest opens a migrated database for the kit's own tests.
package kittest

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/migrate"
	"github.com/davcs86/homelab-node-kit/go/migrate/kit"
	"github.com/davcs86/homelab-node-kit/go/store"
)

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

// Roles parses yaml as acl/roles.yaml.
func Roles(t testing.TB, yaml string) acl.RoleSet {
	t.Helper()
	rs, err := acl.LoadRoles(fstest.MapFS{"acl/roles.yaml": {Data: []byte(yaml)}}, "acl/roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Open returns a SQLite database in a temporary directory with the kit stream and RolesYAML applied.
func Open(t testing.TB) (*store.DB, acl.RoleSet) {
	t.Helper()
	db, err := store.Open(context.Background(), store.Config{Driver: "sqlite", DataDir: t.TempDir(), Name: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rs := Roles(t, RolesYAML)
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
