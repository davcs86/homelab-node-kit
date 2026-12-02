package acl

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Names and permissions are rendered into SQL literals: these patterns keep quotes out.
var (
	namePattern       = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	permissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`)
)

// RoleSet is a parsed roles.yaml: roles and scopes as permission sets, and each service principal's permissions.
type RoleSet struct {
	roles    map[string][]string
	scopes   map[string][]string
	services map[string][]string
}

type rolesFile struct {
	Roles    map[string][]string `yaml:"roles"`
	Scopes   map[string][]string `yaml:"scopes"`
	Services map[string][]string `yaml:"services"`
}

// LoadRoles reads path from fsys. It refuses unknown keys, an empty roles section, a malformed
// name or permission, and a permission listed twice under one name. A scope with no permissions is
// accepted: it grants nothing, so AccessTokenService neither offers nor accepts it.
func LoadRoles(fsys fs.FS, path string) (RoleSet, error) {
	body, err := fs.ReadFile(fsys, path)
	if err != nil {
		return RoleSet{}, fmt.Errorf("roles: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	var f rolesFile
	if err := dec.Decode(&f); err != nil {
		return RoleSet{}, fmt.Errorf("roles: %s: %w", path, err)
	}
	if len(f.Roles) == 0 {
		return RoleSet{}, fmt.Errorf("roles: %s declares no roles", path)
	}
	for section, m := range map[string]map[string][]string{"roles": f.Roles, "scopes": f.Scopes, "services": f.Services} {
		if err := check(section, m); err != nil {
			return RoleSet{}, fmt.Errorf("roles: %s: %w", path, err)
		}
	}
	return RoleSet{roles: f.Roles, scopes: f.Scopes, services: f.Services}, nil
}

func check(section string, m map[string][]string) error {
	for name, perms := range m {
		if !namePattern.MatchString(name) {
			return fmt.Errorf("%s: name %q must match %s", section, name, namePattern)
		}
		seen := map[string]bool{}
		for _, p := range perms {
			if !permissionPattern.MatchString(p) {
				return fmt.Errorf("%s.%s: permission %q must match %s", section, name, p, permissionPattern)
			}
			if seen[p] {
				return fmt.Errorf("%s.%s: permission %q is listed twice", section, name, p)
			}
			seen[p] = true
		}
	}
	return nil
}

// HasScope reports whether roles.yaml declares the scope name.
func (rs RoleSet) HasScope(name string) bool {
	_, ok := rs.scopes[name]
	return ok
}

// Roles returns a copy of every role's permissions, each list sorted, by role name.
func (rs RoleSet) Roles() map[string][]string { return sortedCopy(rs.roles) }

// Scopes returns a copy of every scope's permissions, each list sorted, by scope name.
func (rs RoleSet) Scopes() map[string][]string { return sortedCopy(rs.scopes) }

func sortedCopy(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = slices.Sorted(slices.Values(v))
	}
	return out
}

// GroupRoles returns, sorted and once each, the roles of the set that groups name as <prefix><role>; a group
// of another tenant, or naming no role of the set, is ignored.
func (rs RoleSet) GroupRoles(prefix string, groups []string) []string {
	var roles []string
	for _, g := range groups {
		r, ok := strings.CutPrefix(g, prefix)
		if _, known := rs.roles[r]; ok && known && !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	return roles
}

// Permissions returns, sorted, the permissions roles hold, narrowed to scopes when any are given.
func (rs RoleSet) Permissions(roles, scopes []string) []string {
	set := map[string]bool{}
	for _, r := range roles {
		for _, p := range rs.roles[r] {
			if len(scopes) == 0 || rs.scopesAllow(scopes, p) {
				set[p] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// scopesAllow reports whether the union of scopes' permissions holds permission.
func (rs RoleSet) scopesAllow(scopes []string, permission string) bool {
	for _, s := range scopes {
		if slices.Contains(rs.scopes[s], permission) {
			return true
		}
	}
	return false
}

func (rs RoleSet) serviceAllows(service, permission string) bool {
	return slices.Contains(rs.services[service], permission)
}

// Migration renders SQL, the same for sqlite and postgres, that makes the roles and role_permissions tables
// equal to the role set. Re-running it is harmless; deleting a role also deletes its assignments and grants.
func (rs RoleSet) Migration(dialect string) string {
	if dialect != "sqlite" && dialect != "postgres" {
		panic(errors.New("acl: role migration for dialect " + dialect + " is not implemented"))
	}
	names := slices.Sorted(maps.Keys(rs.roles))
	var roleRows, permRows []string
	for _, r := range names {
		roleRows = append(roleRows, "("+quote(r)+")")
		perms := slices.Clone(rs.roles[r])
		slices.Sort(perms)
		for _, p := range perms {
			permRows = append(permRows, "("+quote(r)+", "+quote(p)+")")
		}
	}
	var b strings.Builder
	b.WriteString("-- nodekit: generated from acl/roles.yaml, do not edit\n")
	fmt.Fprintf(&b, "INSERT INTO roles (name) VALUES\n\t%s\nON CONFLICT DO NOTHING;\n", strings.Join(roleRows, ",\n\t"))
	fmt.Fprintf(&b, "DELETE FROM roles WHERE name NOT IN (%s);\n", strings.Join(quoteAll(names), ", "))
	if len(permRows) == 0 {
		b.WriteString("DELETE FROM role_permissions;\n")
		return b.String()
	}
	fmt.Fprintf(&b, "DELETE FROM role_permissions WHERE (role, permission) NOT IN (VALUES\n\t%s);\n", strings.Join(permRows, ",\n\t"))
	fmt.Fprintf(&b, "INSERT INTO role_permissions (role, permission) VALUES\n\t%s\nON CONFLICT DO NOTHING;\n", strings.Join(permRows, ",\n\t"))
	return b.String()
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = quote(s)
	}
	return out
}
