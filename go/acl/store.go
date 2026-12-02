package acl

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// ErrUnknownRole is returned when a role is not in the roles table.
var ErrUnknownRole = errors.New("acl: unknown role")

// ErrDirectoryUser is returned when assigning a role to a user whose roles come from a directory.
var ErrDirectoryUser = errors.New("acl: the user has a directory identity; their roles come from directory groups")

// NewAuthorizer returns the Authorizer backed by the kit's tables and roles' scopes and services.
// It reads the tables on every call and caches nothing.
func NewAuthorizer(db *store.DB, roles RoleSet) Authorizer {
	return &dbAuthorizer{db: db, roles: roles}
}

type dbAuthorizer struct {
	db    *store.DB
	roles RoleSet
}

// Allow is true when one of p's roles has permission, or a grant on the resource gives p a role that has it.
// A service's permissions come from roles.yaml; a user's are narrowed by the principal's scopes, if any.
func (a *dbAuthorizer) Allow(ctx context.Context, p principal.Principal, permission, resourceType, resourceID string) (bool, error) {
	switch {
	case p.Kind == principal.Service:
		return a.roles.serviceAllows(p.Service, permission), nil
	case p.Kind != principal.User || !a.inScope(p, permission):
		return false, nil
	}
	if ok, err := a.global(ctx, p, permission); ok || err != nil {
		return ok, err
	}
	if resourceType == "" || resourceID == "" {
		return false, nil
	}
	var ok bool
	err := a.db.Reader().QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM grants g
		JOIN role_permissions rp ON rp.role = g.role
		JOIN users u ON u.id = g.user_id
		WHERE g.user_id = ? AND u.disabled = 0 AND g.resource_type = ? AND g.resource_id = ? AND rp.permission = ?)`,
		p.UserID, resourceType, resourceID, permission).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("acl: read grants: %w", err)
	}
	return ok, nil
}

// Visible returns all=true when a role of p has permission, otherwise the ids where a grant gives it.
func (a *dbAuthorizer) Visible(ctx context.Context, p principal.Principal, permission, resourceType string) (bool, []string, error) {
	switch {
	case p.Kind == principal.Service:
		return a.roles.serviceAllows(p.Service, permission), nil, nil
	case p.Kind != principal.User || !a.inScope(p, permission):
		return false, nil, nil
	}
	if ok, err := a.global(ctx, p, permission); ok || err != nil {
		return ok, nil, err
	}
	rows, err := a.db.Reader().QueryContext(ctx, `SELECT DISTINCT g.resource_id FROM grants g
		JOIN role_permissions rp ON rp.role = g.role
		JOIN users u ON u.id = g.user_id
		WHERE g.user_id = ? AND u.disabled = 0 AND g.resource_type = ? AND rp.permission = ?
		ORDER BY g.resource_id`, p.UserID, resourceType, permission)
	if err != nil {
		return false, nil, fmt.Errorf("acl: read grants: %w", err)
	}
	ids, err := column(rows)
	if err != nil {
		return false, nil, fmt.Errorf("acl: read grants: %w", err)
	}
	return false, ids, nil
}

// inScope is true when p carries no scopes, or one of them covers permission.
func (a *dbAuthorizer) inScope(p principal.Principal, permission string) bool {
	return len(p.Scopes) == 0 || a.roles.scopesAllow(p.Scopes, permission)
}

// global reports whether p is an enabled user and one of p.Roles has permission.
func (a *dbAuthorizer) global(ctx context.Context, p principal.Principal, permission string) (bool, error) {
	roleClause := "0"
	args := []any{p.UserID, permission}
	if len(p.Roles) > 0 {
		roleClause = "rp.role IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(p.Roles)), ", ") + ")"
		for _, r := range p.Roles {
			args = append(args, r)
		}
	}
	var ok bool
	err := a.db.Reader().QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM users u, role_permissions rp
		WHERE u.id = ? AND u.disabled = 0 AND rp.permission = ? AND `+roleClause+`)`, args...).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("acl: read role permissions: %w", err)
	}
	return ok, nil
}

// UserRoles returns the roles assigned to a user in this database. It returns none for a user with a
// directory identity, whose roles come from directory groups only and never combine with assignments.
func UserRoles(ctx context.Context, db *store.DB, userID string) ([]string, error) {
	rows, err := db.Reader().QueryContext(ctx, `SELECT a.role FROM assignments a
		WHERE a.user_id = ? AND NOT EXISTS (
			SELECT 1 FROM identities i WHERE i.user_id = a.user_id AND i.issuer <> 'local')
		ORDER BY a.role`, userID)
	if err != nil {
		return nil, fmt.Errorf("acl: read assignments: %w", err)
	}
	roles, err := column(rows)
	if err != nil {
		return nil, fmt.Errorf("acl: read assignments: %w", err)
	}
	return roles, nil
}

// Assign gives a local user a role; assigning a role the user holds is not an error.
func Assign(ctx context.Context, db *store.DB, userID, role string) error {
	if err := CheckRole(ctx, db, role); err != nil {
		return err
	}
	var directory bool
	if err := db.Reader().QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM identities WHERE user_id = ? AND issuer <> 'local')`, userID).Scan(&directory); err != nil {
		return fmt.Errorf("acl: read identities: %w", err)
	}
	if directory {
		return ErrDirectoryUser
	}
	if _, err := db.Writer().ExecContext(ctx,
		`INSERT INTO assignments (user_id, role) VALUES (?, ?) ON CONFLICT DO NOTHING`, userID, role); err != nil {
		return fmt.Errorf("acl: assign: %w", err)
	}
	return nil
}

// Unassign removes a role from a user; removing a role the user lacks is not an error.
func Unassign(ctx context.Context, db *store.DB, userID, role string) error {
	if _, err := db.Writer().ExecContext(ctx, `DELETE FROM assignments WHERE user_id = ? AND role = ?`, userID, role); err != nil {
		return fmt.Errorf("acl: unassign: %w", err)
	}
	return nil
}

// CheckRole returns ErrUnknownRole unless role is in the roles table.
func CheckRole(ctx context.Context, db *store.DB, role string) error {
	var ok bool
	if err := db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE name = ?)`, role).Scan(&ok); err != nil {
		return fmt.Errorf("acl: read roles: %w", err)
	}
	if !ok {
		return fmt.Errorf("%w %q", ErrUnknownRole, role)
	}
	return nil
}

// column reads a one-column result into a slice and closes rows.
func column(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
