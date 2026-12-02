// Package useradmin holds the user-administration operations that the admin CLI and AdminService share.
// Every mutation writes one audit line naming ids only, never a password or a token.
package useradmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
)

var (
	// ErrLastManager refuses a change that would leave no enabled user holding the users-manage permission.
	ErrLastManager = errors.New("useradmin: refused (last manager): no other enabled user would hold " +
		identityv1.PermNodekitUsersManage + "; give it to another user first")
	// ErrDenied is the caller's refusal of a change before it reaches an operation here.
	ErrDenied = errors.New("useradmin: denied")
	// ErrLocalUsersOff refuses creating a local user or setting a local password while password sign-in is off.
	ErrLocalUsersOff = errors.New("useradmin: password sign-in is off")
)

// NotLocalError refuses a password operation on a user with no local identity.
type NotLocalError struct{ Source string }

func (e *NotLocalError) Error() string {
	return "useradmin: the user's identity comes from " + e.Source + "; only a local user has a password here"
}

// UndeclaredScopeError refuses a token scope that roles.yaml does not declare.
type UndeclaredScopeError struct{ Scope string }

func (e *UndeclaredScopeError) Error() string {
	return fmt.Sprintf("admin: scope %q is not declared in roles.yaml", e.Scope)
}

// EmptyScopeError refuses a token scope whose permission list is empty: it would grant nothing.
type EmptyScopeError struct{ Scope string }

func (e *EmptyScopeError) Error() string {
	return fmt.Sprintf("admin: scope %q grants no permission", e.Scope)
}

// Actor kinds an audit line names.
const (
	ActorUser = "user"
	ActorHost = "host"
	// ActorIssuer is an external identity source creating a user on first use.
	ActorIssuer = "issuer"
)

// Actor is who makes a change. The host operator, at the admin CLI, has no id.
type Actor struct {
	Kind string
	ID   string
}

// HostOperator is the person running the admin CLI on the host.
var HostOperator = Actor{Kind: ActorHost}

// UserActor is the signed-in user with id.
func UserActor(id string) Actor { return Actor{Kind: ActorUser, ID: id} }

// Admin runs the operations over one database and role set; log receives the audit lines.
type Admin struct {
	db    *store.DB
	roles acl.RoleSet
	log   *slog.Logger
	// noLocalSignIn: nobody signs in with a password, so a local user's assigned roles manage nothing.
	noLocalSignIn bool
}

// Option configures New.
type Option func(*Admin)

// WithoutLocalSignIn is for a service where password sign-in is off (AUTH_MODE oidc, or no local source): the
// lock-out guard then counts only directory users, by the roles their last sign-in recorded.
func WithoutLocalSignIn() Option { return func(a *Admin) { a.noLocalSignIn = true } }

// New returns the operations over db; a nil log discards the audit lines.
func New(db *store.DB, roles acl.RoleSet, log *slog.Logger, opts ...Option) *Admin {
	if log == nil {
		log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	a := &Admin{db: db, roles: roles, log: log}
	for _, o := range opts {
		o(a)
	}
	return a
}

// User is a user with their roles (acl.UserRoles).
type User struct {
	identity.User
	Roles []string
}

// List returns every user with their roles, ordered by username.
func (a *Admin) List(ctx context.Context) ([]User, error) {
	users, err := identity.List(ctx, a.db)
	if err != nil {
		return nil, err
	}
	out := make([]User, len(users))
	for i, u := range users {
		out[i].User = u
		if out[i].Roles, err = acl.UserRoles(ctx, a.db, u.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Get returns the user with userID, or identity.ErrNoUser.
func (a *Admin) Get(ctx context.Context, userID string) (User, error) {
	u, err := identity.Lookup(ctx, a.db, userID)
	if err != nil {
		return User{}, err
	}
	roles, err := acl.UserRoles(ctx, a.db, userID)
	if err != nil {
		return User{}, err
	}
	return User{User: u, Roles: roles}, nil
}

// Audit writes the one line for a change refused before it reached an operation here.
func (a *Admin) Audit(ctx context.Context, actor Actor, action, target string, err error) {
	a.log.InfoContext(ctx, "audit",
		slog.String("actor_kind", actor.Kind),
		slog.String("actor_id", actor.ID),
		slog.String("action", action),
		slog.String("target_id", target),
		slog.String("outcome", Outcome(err)))
}

// Outcome names err for an audit line: ok, a refusal's reason, or error.
func Outcome(err error) string {
	var notLocal *NotLocalError
	var undeclared *UndeclaredScopeError
	var empty *EmptyScopeError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrLastManager):
		return "last_manager"
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.As(err, &notLocal), errors.Is(err, ErrLocalUsersOff):
		return "not_local"
	case errors.Is(err, identity.ErrNoUser), errors.Is(err, session.ErrNoToken):
		return "not_found"
	case errors.Is(err, local.ErrUsernameTaken), errors.Is(err, session.ErrTokenNameTaken),
		errors.Is(err, identity.ErrIdentityTaken), errors.Is(err, identity.ErrLinkRequired), errors.Is(err, identity.ErrAlreadyLinked):
		return "exists"
	case errors.Is(err, identity.ErrNoRole):
		return "no_role"
	case errors.Is(err, identity.ErrNotLinked):
		return "not_linked"
	case errors.Is(err, identity.ErrDisabled):
		return "disabled"
	case errors.Is(err, acl.ErrDirectoryUser):
		return "directory_user"
	case errors.As(err, &undeclared), errors.As(err, &empty), errors.Is(err, acl.ErrUnknownRole), errors.Is(err, local.ErrPasswordLength),
		errors.Is(err, local.ErrUsernameFormat), errors.Is(err, identity.ErrNoUsername), errors.Is(err, identity.ErrLocalIssuer),
		errors.Is(err, identity.ErrUsernameFormat):
		return "invalid"
	}
	return "error"
}

// CreateUser adds a local user with a password and roles; it returns the new user's id.
func (a *Admin) CreateUser(ctx context.Context, actor Actor, username, password string, roles ...string) (id string, err error) {
	defer func() { a.Audit(ctx, actor, "CreateUser", id, err) }()
	return local.Create(ctx, a.db, username, password, roles...)
}

// CreateExternalUser adds a user whose only identity is (issuer, subject); their roles come from that
// source's groups. It returns the new user's id.
func (a *Admin) CreateExternalUser(ctx context.Context, actor Actor, username, issuer, subject string) (id string, err error) {
	defer func() { a.Audit(ctx, actor, "CreateExternalUser", id, err) }()
	return identity.CreateExternal(ctx, a.db, username, issuer, subject)
}

// LinkIdentity gives an existing user the identity (issuer, subject); from then on the user's roles come
// from that source's groups. It returns ErrLastManager, changing nothing, when that would leave no manager.
func (a *Admin) LinkIdentity(ctx context.Context, actor Actor, userID, issuer, subject string) (err error) {
	defer func() { a.Audit(ctx, actor, "LinkIdentity", userID, err) }()
	return a.guarded(ctx, func(tx *sql.Tx) error { return identity.Link(ctx, tx, userID, issuer, subject) })
}

// Admit lets in the person res proves, mapping res.Groups named <groupPrefix><role> to roles and creating the user
// on first use under identity.Admit's rule. It is the one decision for every external identity source; record is
// set by a sign-in through the provider. A creation and a refusal are audited.
func (a *Admin) Admit(ctx context.Context, res identity.Result, groupPrefix string, accounts identity.ExternalAccounts, record bool) (adm identity.Admitted, err error) {
	defer func() {
		if adm.Created || err != nil {
			a.Audit(ctx, Actor{Kind: ActorIssuer}, "ProvisionUser", adm.ID, err)
		}
	}()
	return identity.Admit(ctx, a.db, identity.Admission{Result: res, Roles: a.roles.GroupRoles(groupPrefix, res.Groups),
		Accounts: accounts, Record: record})
}

// Withdraw clears the directory roles of the user holding res's identity, which its source says is no longer in the
// tenant; a change is audited, and with nothing to clear nothing is written or audited.
func (a *Admin) Withdraw(ctx context.Context, res identity.Result) error {
	id, err := identity.Withdraw(ctx, a.db, res)
	if id != "" {
		a.Audit(ctx, Actor{Kind: ActorIssuer}, "WithdrawRoles", id, err)
	}
	return err
}

// LinkSignedIn gives the signed-in user userID the identity res, which they have just proved at the provider, and
// records the roles res.Groups map to. A person holding none of the tenant's role groups is identity.ErrNoRole; a
// link that would leave no manager is ErrLastManager. Either changes nothing.
func (a *Admin) LinkSignedIn(ctx context.Context, userID string, res identity.Result, groupPrefix string) (err error) {
	defer func() { a.Audit(ctx, UserActor(userID), "LinkIdentity", userID, err) }()
	roles := a.roles.GroupRoles(groupPrefix, res.Groups)
	if len(roles) == 0 {
		return identity.ErrNoRole
	}
	return a.guarded(ctx, func(tx *sql.Tx) error {
		if err := identity.Link(ctx, tx, userID, res.Issuer, res.Subject); err != nil {
			return err
		}
		return acl.SetDirectoryRoles(ctx, tx, userID, roles)
	})
}

// SetDisabled disables or enables a user; disabling also deletes the user's sessions and access tokens.
// It returns ErrLastManager, changing nothing, when the change would leave no manager.
func (a *Admin) SetDisabled(ctx context.Context, actor Actor, userID string, disabled bool) (err error) {
	defer func() { a.Audit(ctx, actor, "SetUserDisabled", userID, err) }()
	return a.guarded(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = $1 WHERE id = $2`, disabled, userID)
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
func (a *Admin) RevokeRole(ctx context.Context, actor Actor, userID, role string) (err error) {
	defer func() { a.Audit(ctx, actor, "RevokeRole", userID, err) }()
	return a.guarded(ctx, func(tx *sql.Tx) error {
		if err := exists(ctx, tx, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assignments WHERE user_id = $1 AND role = $2`, userID, role); err != nil {
			return fmt.Errorf("useradmin: revoke role: %w", err)
		}
		return nil
	})
}

// AssignRole gives a local user a role from the role set; holding it already is not an error.
func (a *Admin) AssignRole(ctx context.Context, actor Actor, userID, role string) (err error) {
	defer func() { a.Audit(ctx, actor, "AssignRole", userID, err) }()
	if _, err := a.Get(ctx, userID); err != nil {
		return err
	}
	return acl.Assign(ctx, a.db, userID, role)
}

// Grant gives a user a role on one resource, whatever the user's identity source.
func (a *Admin) Grant(ctx context.Context, actor Actor, userID, resourceType, resourceID, role string) (err error) {
	defer func() { a.Audit(ctx, actor, "Grant", userID, err) }()
	return acl.Grant(ctx, a.db, userID, resourceType, resourceID, role)
}

// Ungrant removes one grant; removing a grant that does not exist is not an error.
func (a *Admin) Ungrant(ctx context.Context, actor Actor, userID, resourceType, resourceID, role string) (err error) {
	defer func() { a.Audit(ctx, actor, "Ungrant", userID, err) }()
	return acl.Ungrant(ctx, a.db, userID, resourceType, resourceID, role)
}

// ResetPassword replaces the local password of a user who has a local identity, whatever other
// identities they hold, and deletes the user's sessions and access tokens.
func (a *Admin) ResetPassword(ctx context.Context, actor Actor, userID, password string) (err error) {
	defer func() { a.Audit(ctx, actor, "ResetPassword", userID, err) }()
	u, err := identity.Lookup(ctx, a.db, userID)
	if err != nil {
		return err
	}
	err = local.ChangePassword(ctx, a.db, userID, password, "")
	if errors.Is(err, identity.ErrNoUser) {
		return &NotLocalError{Source: u.Source}
	}
	return err
}

// CheckScopes refuses the first scope roles.yaml does not declare, or declares with no permissions.
func (a *Admin) CheckScopes(scopes []string) error {
	declared := a.roles.Scopes()
	for _, s := range scopes {
		perms, ok := declared[s]
		switch {
		case !ok:
			return &UndeclaredScopeError{Scope: s}
		case len(perms) == 0:
			return &EmptyScopeError{Scope: s}
		}
	}
	return nil
}

// CreateToken issues an access token for an enabled user; every scope must be declared in roles.yaml.
func (a *Admin) CreateToken(ctx context.Context, actor Actor, userID, name string, scopes []string, ttl time.Duration) (token, id string, err error) {
	defer func() { a.Audit(ctx, actor, "CreateToken", id, err) }()
	if err := a.CheckScopes(scopes); err != nil {
		return "", "", err
	}
	return session.NewTokens(a.db).Create(ctx, userID, name, scopes, ttl)
}

// RevokeToken deletes the user's token with id; another user's id answers as an unknown one.
func (a *Admin) RevokeToken(ctx context.Context, actor Actor, userID, id string) (err error) {
	defer func() { a.Audit(ctx, actor, "RevokeToken", id, err) }()
	return session.NewTokens(a.db).Revoke(ctx, userID, id)
}

// guardLock serialises every guarded change, so each counts managers after the last one committed.
const guardLock = "nodekit.useradmin.managers"

// guarded runs change in one write transaction holding guardLock, and rolls it back with ErrLastManager when
// it took the number of enabled managers from some to none.
func (a *Admin) guarded(ctx context.Context, change func(*sql.Tx) error) (err error) {
	tx, err := a.db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("useradmin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = a.db.LockTx(ctx, tx, guardLock); err != nil {
		return err
	}
	before, err := managers(ctx, tx, a.noLocalSignIn)
	if err != nil {
		return err
	}
	if err = change(tx); err != nil {
		return err
	}
	after, err := managers(ctx, tx, a.noLocalSignIn)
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

// managers counts enabled users holding users-manage: local users by assigned roles (none when directoryOnly),
// directory users by the roles their last sign-in recorded (acl.UserRoles).
func managers(ctx context.Context, tx *sql.Tx, directoryOnly bool) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT r.user_id) FROM (
			SELECT a.user_id, a.role FROM assignments a WHERE NOT $2 AND NOT EXISTS (
				SELECT 1 FROM identities i WHERE i.user_id = a.user_id AND i.issuer <> 'local')
			UNION ALL
			SELECT d.user_id, d.role FROM directory_roles d WHERE EXISTS (
				SELECT 1 FROM identities i WHERE i.user_id = d.user_id AND i.issuer <> 'local')
		) r
		JOIN role_permissions rp ON rp.role = r.role
		JOIN users u ON u.id = r.user_id
		WHERE rp.permission = $1 AND u.disabled = FALSE`,
		identityv1.PermNodekitUsersManage, directoryOnly).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("useradmin: count managers: %w", err)
	}
	return n, nil
}

func exists(ctx context.Context, tx *sql.Tx, userID string) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&ok); err != nil {
		return fmt.Errorf("useradmin: read users: %w", err)
	}
	if !ok {
		return identity.ErrNoUser
	}
	return nil
}
