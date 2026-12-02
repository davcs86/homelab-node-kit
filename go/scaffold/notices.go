package scaffold

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
)

// RolesFile is the tenant's role set.
const RolesFile = "api/acl/roles.yaml"

// Notices returns advice that never fails check or upgrade: that RolesFile grants neither user-administration
// permission to any role, and that a tenant with a directory source (sso, ldap) lacks keys of edge-tenant.yml the
// platform schema supports. An
// unreadable file is check's concern, not a notice.
func Notices(dir string) []string {
	roles, err := readRoles(dir)
	if err != nil {
		return nil
	}
	var out []string
	if !slices.ContainsFunc(slices.Collect(maps.Values(roles)), func(perms []string) bool {
		return slices.Contains(perms, identityv1.PermNodekitUsersRead) || slices.Contains(perms, identityv1.PermNodekitUsersManage)
	}) {
		out = append(out, RolesFile+" grants "+identityv1.PermNodekitUsersRead+" and "+identityv1.PermNodekitUsersManage+
			" to no role, so nobody can use user administration. To allow it,"+
			" add both to a role, for example:\n    admin: [<its permissions>, "+identityv1.PermNodekitUsersRead+", "+
			identityv1.PermNodekitUsersManage+"]")
	}
	if n := roleGroupNotice(dir, slices.Sorted(maps.Keys(roles))); n != "" {
		out = append(out, n)
	}
	return out
}

func readRoles(dir string) (map[string][]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(RolesFile)))
	if err != nil {
		return nil, err
	}
	var f struct {
		Roles map[string][]string `yaml:"roles"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f.Roles, nil
}

// roleNames are the roles RolesFile defines, sorted.
func roleNames(dir string) ([]string, error) {
	roles, err := readRoles(dir)
	return slices.Sorted(maps.Keys(roles)), err
}

// roleGroupNotice names what a directory-source tenant's edge-tenant.yml lacks of the keys the platform schema
// supports: the top-level roles (each role of RolesFile) and groups: true on each OIDC client. Without them nobody
// holds a role.
func roleGroupNotice(dir string, roles []string) string {
	cfg, err := readConfig(dir)
	if err != nil || !cfg.hasDirectorySource() || !schemaHasRoles() {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return ""
	}
	var m struct {
		Roles []string         `yaml:"roles"`
		OIDC  []map[string]any `yaml:"oidc"`
	}
	if yaml.Unmarshal(b, &m) != nil {
		return ""
	}
	var lacks []string
	for _, r := range roles {
		if !slices.Contains(m.Roles, r) {
			lacks = append(lacks, "roles: "+r)
		}
	}
	for _, c := range m.OIDC {
		if schemaHasRoleGroups() && c["groups"] != true {
			lacks = append(lacks, fmt.Sprintf("groups: true on the oidc client %v", c["client"]))
		}
	}
	if len(lacks) == 0 {
		return ""
	}
	return ManifestFile + " lacks keys the platform needs to give people roles through its directory, so nobody " +
		"holds one and every sign-in through the provider or the directory is refused:\n    " + strings.Join(lacks, "\n    ")
}
