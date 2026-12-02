// Package kit holds the kit's own migrations: users, identities, sessions, roles, grants and access tokens.
package kit

import (
	"embed"
	"fmt"
	"io/fs"

	"github.com/davcs86/homelab-node-kit/go/migrate"
)

//go:embed sqlite/*.sql postgres/*.sql
var files embed.FS

// Stream returns the kit's migration stream for dialect, sqlite or postgres; run it before the tenant's stream.
// Both dialects hold the same files by number, and file n leaves the same tables in each.
func Stream(dialect string) (migrate.Stream, error) {
	switch dialect {
	case "sqlite", "postgres":
		sub, err := fs.Sub(files, dialect)
		if err != nil {
			return migrate.Stream{}, err
		}
		return migrate.Stream{Name: "kit", FS: sub, Dialect: dialect}, nil
	default:
		return migrate.Stream{}, fmt.Errorf("kit migrations: unknown dialect %q", dialect)
	}
}
