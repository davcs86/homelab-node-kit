package scaffold

import (
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"

	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
)

// RolesFile is the tenant's role set.
const RolesFile = "api/acl/roles.yaml"

// Notices returns advice that never fails check or upgrade: today, that RolesFile grants neither
// user-administration permission to any role. An unreadable roles file is check's concern, not a notice.
func Notices(dir string) []string {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(RolesFile)))
	if err != nil {
		return nil
	}
	var f struct {
		Roles map[string][]string `yaml:"roles"`
	}
	if yaml.Unmarshal(b, &f) != nil {
		return nil
	}
	for _, perms := range f.Roles {
		if slices.Contains(perms, identityv1.PermNodekitUsersRead) || slices.Contains(perms, identityv1.PermNodekitUsersManage) {
			return nil
		}
	}
	return []string{RolesFile + " grants " + identityv1.PermNodekitUsersRead + " and " + identityv1.PermNodekitUsersManage +
		" to no role, so nobody can use user administration. To allow it," +
		" add both to a role, for example:\n    admin: [<its permissions>, " + identityv1.PermNodekitUsersRead + ", " +
		identityv1.PermNodekitUsersManage + "]"}
}
