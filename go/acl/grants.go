package acl

import (
	"context"
	"fmt"

	"github.com/davcs86/homelab-node-kit/go/store"
)

// Grant gives a user a role on one resource, whatever the user's identity source.
func Grant(ctx context.Context, db *store.DB, userID, resourceType, resourceID, role string) error {
	if resourceType == "" || resourceID == "" {
		return fmt.Errorf("acl: a grant needs a resource type and id")
	}
	if err := CheckRole(ctx, db, role); err != nil {
		return err
	}
	if _, err := db.Writer().ExecContext(ctx, `INSERT INTO grants (user_id, resource_type, resource_id, role)
		VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, userID, resourceType, resourceID, role); err != nil {
		return fmt.Errorf("acl: grant: %w", err)
	}
	return nil
}

// Ungrant removes one grant; removing a grant that does not exist is not an error.
func Ungrant(ctx context.Context, db *store.DB, userID, resourceType, resourceID, role string) error {
	if _, err := db.Writer().ExecContext(ctx, `DELETE FROM grants
		WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3 AND role = $4`, userID, resourceType, resourceID, role); err != nil {
		return fmt.Errorf("acl: ungrant: %w", err)
	}
	return nil
}
