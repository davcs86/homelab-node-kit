// Package local is the password identity source: argon2id hashes in the tenant's database.
package local

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/store"
)

const (
	MinPasswordLen = 16
	// MaxPasswordLen bounds the bytes hashed per attempt.
	MaxPasswordLen = 1024
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Source authenticates local users by password.
type Source struct{ db *store.DB }

var _ identity.Source = (*Source)(nil)

// NewSource returns the local source over db.
func NewSource(db *store.DB) *Source { return &Source{db: db} }

// Name is the source's issuer.
func (s *Source) Name() string { return identity.LocalIssuer }

// Authenticate proves username's password. A wrong password, an unknown username and a disabled
// user all cost one hash and return ErrInvalidCredentials; with no user at all it returns ErrLoginClosed.
func (s *Source) Authenticate(ctx context.Context, username, password string) (identity.Result, error) {
	var anyUser bool
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&anyUser); err != nil {
		return identity.Result{}, fmt.Errorf("local: read users: %w", err)
	}
	if !anyUser {
		return identity.Result{}, identity.ErrLoginClosed
	}
	if password == "" || len(password) > MaxPasswordLen {
		return identity.Result{}, identity.ErrInvalidCredentials
	}
	var id, name, hash string
	var disabled bool
	err := s.db.Reader().QueryRowContext(ctx, `SELECT u.id, u.username, u.disabled, i.secret_hash
		FROM users u JOIN identities i ON i.user_id = u.id AND i.issuer = 'local'
		WHERE u.username = ?`, username).Scan(&id, &name, &disabled, &hash)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.Result{}, fmt.Errorf("local: read identity: %w", err)
	}
	if !found {
		if hash, err = dummyHash(); err != nil {
			return identity.Result{}, err
		}
	}
	match, err := verifyPassword(ctx, password, hash)
	if err != nil {
		return identity.Result{}, err
	}
	if !found || !match || disabled {
		return identity.Result{}, identity.ErrInvalidCredentials
	}
	return identity.Result{Issuer: identity.LocalIssuer, Subject: id, Username: name}, nil
}

func checkPassword(password string) error {
	if len(password) < MinPasswordLen || len(password) > MaxPasswordLen {
		return fmt.Errorf("local: a password must be %d to %d bytes", MinPasswordLen, MaxPasswordLen)
	}
	return nil
}

// Create adds a user with a local password identity and returns the user's id.
func Create(ctx context.Context, db *store.DB, username, password string) (id string, err error) {
	if !usernamePattern.MatchString(username) {
		return "", fmt.Errorf("local: a username must match %s", usernamePattern)
	}
	if err := checkPassword(password); err != nil {
		return "", err
	}
	hash, err := hashPassword(ctx, password)
	if err != nil {
		return "", err
	}
	if id, err = identity.NewUserID(); err != nil {
		return "", err
	}
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("local: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	var taken bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, username).Scan(&taken); err != nil {
		return "", fmt.Errorf("local: read users: %w", err)
	}
	if taken {
		return "", fmt.Errorf("local: username %q is taken", username)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO users (id, username, created_at) VALUES (?, ?, ?)`, id, username, time.Now().Unix()); err != nil {
		return "", fmt.Errorf("local: create user: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject, secret_hash) VALUES (?, 'local', ?, ?)`, id, id, hash); err != nil {
		return "", fmt.Errorf("local: create identity: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("local: %w", err)
	}
	return id, nil
}

// SetPassword replaces username's local password and deletes the user's sessions.
func SetPassword(ctx context.Context, db *store.DB, username, password string) (err error) {
	if err := checkPassword(password); err != nil {
		return err
	}
	hash, err := hashPassword(ctx, password)
	if err != nil {
		return err
	}
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("local: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	var id string
	err = tx.QueryRowContext(ctx, `UPDATE identities SET secret_hash = ?
		WHERE issuer = 'local' AND user_id = (SELECT id FROM users WHERE username = ?) RETURNING user_id`, hash, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNoUser
	}
	if err != nil {
		return fmt.Errorf("local: set password: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("local: revoke sessions: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("local: %w", err)
	}
	return nil
}
