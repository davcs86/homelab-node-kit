// Package identity proves who a person is and finds their user record by (issuer, subject), never by username.
package identity

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/davcs86/homelab-node-kit/go/store"
)

// LocalIssuer is the issuer of password identities held in the tenant's database.
const LocalIssuer = "local"

var (
	// ErrInvalidCredentials is the one answer to a wrong password, an unknown username or a disabled user.
	ErrInvalidCredentials = errors.New("identity: invalid credentials")
	// ErrLoginClosed refuses password login while no user exists.
	ErrLoginClosed = errors.New("identity: login is closed until the first user is created")
	// ErrLinkRequired refuses a first directory login whose username belongs to an existing user.
	ErrLinkRequired = errors.New("identity: username taken; sign in locally and link the directory account")
	ErrDisabled     = errors.New("identity: user is disabled")
	ErrNoUser       = errors.New("identity: no such user")
)

// Result is a proven identity.
type Result struct {
	Issuer   string
	Subject  string
	Username string
	Groups   []string
}

// Source proves a person's identity from a username and password.
type Source interface {
	Name() string
	Authenticate(ctx context.Context, username, password string) (Result, error)
}

// NewUserID returns a random user id.
func NewUserID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// FindUser returns the id of the enabled user holding res's identity. A directory identity whose
// username matches an existing user is refused with ErrLinkRequired and writes nothing.
func FindUser(ctx context.Context, db *store.DB, res Result) (string, error) {
	if res.Issuer == "" || res.Subject == "" {
		return "", errors.New("identity: result has no issuer or subject")
	}
	var id string
	var disabled bool
	err := db.Reader().QueryRowContext(ctx, `SELECT u.id, u.disabled FROM identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = ? AND i.subject = ?`, res.Issuer, res.Subject).Scan(&id, &disabled)
	switch {
	case err == nil && disabled:
		return "", ErrDisabled
	case err == nil:
		return id, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("identity: read identities: %w", err)
	case res.Issuer == LocalIssuer:
		return "", ErrNoUser
	}
	var taken bool
	if err := db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, res.Username).Scan(&taken); err != nil {
		return "", fmt.Errorf("identity: read users: %w", err)
	}
	if taken {
		return "", ErrLinkRequired
	}
	// Creating the user on a first directory login belongs to the directory sources.
	return "", ErrNoUser
}

// UserID returns the id of the user named username.
func UserID(ctx context.Context, db *store.DB, username string) (string, error) {
	var id string
	err := db.Reader().QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoUser
	}
	if err != nil {
		return "", fmt.Errorf("identity: read users: %w", err)
	}
	return id, nil
}

// SetDisabled disables or enables a user; disabling also deletes the user's sessions and access tokens.
func SetDisabled(ctx context.Context, db *store.DB, username string, disabled bool) (err error) {
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	var id string
	if err = tx.QueryRowContext(ctx, `UPDATE users SET disabled = ? WHERE username = ? RETURNING id`, disabled, username).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoUser
		}
		return fmt.Errorf("identity: update user: %w", err)
	}
	if disabled {
		if err = RevokeAll(ctx, tx, id); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// RevokeAll deletes a user's sessions and access tokens inside tx.
func RevokeAll(ctx context.Context, tx *sql.Tx, userID string) error {
	return RevokeAllExcept(ctx, tx, userID, "")
}

// RevokeAllExcept is RevokeAll keeping the one session whose token hash is keepSession.
func RevokeAllExcept(ctx context.Context, tx *sql.Tx, userID, keepSession string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, userID, keepSession); err != nil {
		return fmt.Errorf("identity: revoke sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_tokens WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("identity: revoke access_tokens: %w", err)
	}
	return nil
}

// User is one row of List.
type User struct {
	ID       string
	Username string
	Disabled bool
	// Directory is true when the user has a non-local identity.
	Directory bool
}

// List returns every user, ordered by username.
func List(ctx context.Context, db *store.DB) ([]User, error) {
	rows, err := db.Reader().QueryContext(ctx, `SELECT u.id, u.username, u.disabled,
		EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.issuer <> 'local')
		FROM users u ORDER BY u.username`)
	if err != nil {
		return nil, fmt.Errorf("identity: list users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Disabled, &u.Directory); err != nil {
			return nil, fmt.Errorf("identity: list users: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity: list users: %w", err)
	}
	return out, nil
}
