// Package local is the password identity source: argon2id hashes in the tenant's database.
package local

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/store"
)

const (
	// MinPasswordLen counts characters.
	MinPasswordLen = 16
	// MaxPasswordLen counts bytes: it bounds what is hashed per attempt.
	MaxPasswordLen = 1024
)

var usernamePattern = identity.UsernamePattern

// Source authenticates local users by password.
type Source struct {
	db *store.DB
	// dummy is verified against for an unknown username, so that path costs one real hash.
	dummy    string
	dummyErr error
}

var _ identity.Source = (*Source)(nil)

// NewSource returns the local source over db; it hashes once, up front, for unknown usernames.
func NewSource(db *store.DB) *Source {
	s := &Source{db: db}
	s.dummy, s.dummyErr = hashPassword(context.Background(), rand.Text())
	return s
}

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
		WHERE u.username = $1`, identity.FoldUsername(username)).Scan(&id, &name, &disabled, &hash)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.Result{}, fmt.Errorf("local: read identity: %w", err)
	}
	if !found {
		if s.dummyErr != nil {
			return identity.Result{}, s.dummyErr
		}
		hash = s.dummy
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

// ErrPasswordLength refuses a new password shorter than MinPasswordLen or longer than MaxPasswordLen.
var ErrPasswordLength = fmt.Errorf("local: a password must be at least %d characters and at most %d bytes", MinPasswordLen, MaxPasswordLen)

func checkPassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordLen || len(password) > MaxPasswordLen {
		return ErrPasswordLength
	}
	return nil
}

var (
	// ErrUsernameFormat refuses a username that does not match usernamePattern.
	ErrUsernameFormat = fmt.Errorf("local: a username must match %s", usernamePattern)
	// ErrUsernameTaken matches, through errors.Is, the error for a username another user holds.
	ErrUsernameTaken = errors.New("local: username is taken")
)

type takenError string

func (e takenError) Error() string        { return fmt.Sprintf("local: username %q is taken", string(e)) }
func (e takenError) Is(target error) bool { return target == ErrUsernameTaken }

// Create adds a user with a local password identity and roles, all in one transaction, and returns
// the user's id. An unknown role fails with acl.ErrUnknownRole and creates nothing.
func Create(ctx context.Context, db *store.DB, username, password string, roles ...string) (id string, err error) {
	if !usernamePattern.MatchString(username) {
		return "", ErrUsernameFormat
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
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, username).Scan(&taken); err != nil {
		return "", fmt.Errorf("local: read users: %w", err)
	}
	if taken {
		return "", takenError(username)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO users (id, username, created_at) VALUES ($1, $2, $3)`, id, username, time.Now().Unix()); err != nil {
		if store.IsUniqueViolation(err) {
			return "", takenError(username)
		}
		return "", fmt.Errorf("local: create user: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject, secret_hash) VALUES ($1, 'local', $2, $3)`, id, id, hash); err != nil {
		return "", fmt.Errorf("local: create identity: %w", err)
	}
	for _, role := range roles {
		var res sql.Result
		if res, err = tx.ExecContext(ctx, `INSERT INTO assignments (user_id, role) SELECT $1, name FROM roles WHERE name = $2
			ON CONFLICT DO NOTHING`, id, role); err != nil {
			return "", fmt.Errorf("local: assign role: %w", err)
		}
		var n int64
		if n, err = res.RowsAffected(); err != nil {
			return "", fmt.Errorf("local: assign role: %w", err)
		}
		if n == 0 {
			var known bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE name = $1)`, role).Scan(&known); err != nil {
				return "", fmt.Errorf("local: read roles: %w", err)
			}
			if !known {
				return "", fmt.Errorf("%w %q", acl.ErrUnknownRole, role)
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("local: %w", err)
	}
	return id, nil
}

// ChangePassword replaces the local password of the user with userID and deletes the user's access
// tokens and every session except the one whose token hash is keepSession; "" keeps none.
func ChangePassword(ctx context.Context, db *store.DB, userID, password, keepSession string) (err error) {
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
	err = tx.QueryRowContext(ctx, `UPDATE identities SET secret_hash = $1
		WHERE issuer = 'local' AND user_id = $2 RETURNING user_id`, hash, userID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ErrNoUser
	}
	if err != nil {
		return fmt.Errorf("local: set password: %w", err)
	}
	if err = identity.RevokeAllExcept(ctx, tx, id, keepSession); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("local: %w", err)
	}
	return nil
}
