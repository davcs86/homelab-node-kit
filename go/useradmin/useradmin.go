// Package useradmin holds the user-administration operations that the admin CLI and AdminService share.
package useradmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// ErrLastManager refuses a change that would leave no enabled user holding the users-manage permission.
var ErrLastManager = errors.New("useradmin: refused (last manager): no other enabled user would hold " +
	identityv1.PermNodekitUsersManage + "; give it to another user first")

// NotLocalError refuses a password operation on a user whose identity comes from another source.
type NotLocalError struct{ Source string }

func (e *NotLocalError) Error() string {
	return "useradmin: the user's identity comes from " + e.Source + "; only a local user has a password here"
}

// UndeclaredScopeError refuses a token scope that roles.yaml does not declare.
type UndeclaredScopeError struct{ Scope string }

func (e *UndeclaredScopeError) Error() string {
	return fmt.Sprintf("admin: scope %q is not declared in roles.yaml", e.Scope)
}

// User is a user with their assigned roles; Roles is empty for a directory user.
type User struct {
	identity.User
	Roles []string
}

// List returns every user with their roles, ordered by username.
func List(ctx context.Context, db *store.DB) ([]User, error) {
	users, err := identity.List(ctx, db)
	if err != nil {
		return nil, err
	}
	out := make([]User, len(users))
	for i, u := range users {
		out[i].User = u
		if out[i].Roles, err = acl.UserRoles(ctx, db, u.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Get returns the user with userID, or identity.ErrNoUser.
func Get(ctx context.Context, db *store.DB, userID string) (User, error) {
	u, err := identity.Lookup(ctx, db, userID)
	if err != nil {
		return User{}, err
	}
	roles, err := acl.UserRoles(ctx, db, userID)
	if err != nil {
		return User{}, err
	}
	return User{User: u, Roles: roles}, nil
}

// SetDisabled disables or enables a user; disabling also deletes the user's sessions and access tokens.
// It returns ErrLastManager, changing nothing, when the change would leave no manager.
func SetDisabled(ctx context.Context, db *store.DB, userID string, disabled bool) error {
	return guarded(ctx, db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, userID)
		if err != nil {
			return fmt.Errorf("useradmin: update user: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("useradmin: update user: %w", err)
		} else if n == 0 {
			return identity.ErrNoUser
		}
		if disabled {
			return identity.RevokeAll(ctx, tx, userID)
		}
		return nil
	})
}

// RevokeRole removes a role from a user; removing a role the user lacks is not an error. It returns
// ErrLastManager, changing nothing, when the change would leave no manager.
func RevokeRole(ctx context.Context, db *store.DB, userID, role string) error {
	return guarded(ctx, db, func(tx *sql.Tx) error {
		if err := exists(ctx, tx, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assignments WHERE user_id = ? AND role = ?`, userID, role); err != nil {
			return fmt.Errorf("useradmin: revoke role: %w", err)
		}
		return nil
	})
}

// AssignRole gives a local user a role from the role set; holding it already is not an error.
func AssignRole(ctx context.Context, db *store.DB, userID, role string) error {
	if _, err := Get(ctx, db, userID); err != nil {
		return err
	}
	return acl.Assign(ctx, db, userID, role)
}

// ResetPassword replaces a local user's password and deletes the user's sessions and access tokens.
func ResetPassword(ctx context.Context, db *store.DB, userID, password string) error {
	u, err := Get(ctx, db, userID)
	if err != nil {
		return err
	}
	if u.Source != identity.LocalIssuer {
		return &NotLocalError{Source: u.Source}
	}
	return local.ChangePassword(ctx, db, userID, password, "")
}

// CreateToken issues an access token for an enabled user; every scope must be declared in roles.
func CreateToken(ctx context.Context, db *store.DB, roles acl.RoleSet, userID, name string, scopes []string, ttl time.Duration) (token, id string, err error) {
	for _, s := range scopes {
		if !roles.HasScope(s) {
			return "", "", &UndeclaredScopeError{Scope: s}
		}
	}
	return session.NewTokens(db).Create(ctx, userID, name, scopes, ttl)
}

// guarded runs change in one write transaction, which holds the write lock, and rolls it back with
// ErrLastManager when it took the number of enabled managers from some to none.
func guarded(ctx context.Context, db *store.DB, change func(*sql.Tx) error) (err error) {
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("useradmin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	before, err := managers(ctx, tx)
	if err != nil {
		return err
	}
	if err = change(tx); err != nil {
		return err
	}
	after, err := managers(ctx, tx)
	if err != nil {
		return err
	}
	if before > 0 && after == 0 {
		return ErrLastManager
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("useradmin: %w", err)
	}
	return nil
}

// managers counts enabled users whose assigned roles hold the users-manage permission. A directory user's
// assignments do not count: their roles come from directory groups.
func managers(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT a.user_id) FROM assignments a
		JOIN role_permissions rp ON rp.role = a.role
		JOIN users u ON u.id = a.user_id
		WHERE rp.permission = ? AND u.disabled = 0 AND NOT EXISTS (
			SELECT 1 FROM identities i WHERE i.user_id = a.user_id AND i.issuer <> 'local')`,
		identityv1.PermNodekitUsersManage).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("useradmin: count managers: %w", err)
	}
	return n, nil
}

func exists(ctx context.Context, tx *sql.Tx, userID string) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = ?)`, userID).Scan(&ok); err != nil {
		return fmt.Errorf("useradmin: read users: %w", err)
	}
	if !ok {
		return identity.ErrNoUser
	}
	return nil
}
