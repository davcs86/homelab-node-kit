// Package identity proves who a person is and finds their user record by (issuer, subject), never by username.
package identity

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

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
		WHERE i.issuer = $1 AND i.subject = $2`, res.Issuer, res.Subject).Scan(&id, &disabled)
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
	if err := db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, FoldUsername(res.Username)).Scan(&taken); err != nil {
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
	err := db.Reader().QueryRowContext(ctx, `SELECT id FROM users WHERE username = $1`, FoldUsername(username)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoUser
	}
	if err != nil {
		return "", fmt.Errorf("identity: read users: %w", err)
	}
	return id, nil
}

// RevokeAll deletes a user's sessions and access tokens inside tx.
func RevokeAll(ctx context.Context, tx *sql.Tx, userID string) error {
	return RevokeAllExcept(ctx, tx, userID, "")
}

// RevokeAllExcept is RevokeAll keeping the one session whose token hash is keepSession.
func RevokeAllExcept(ctx context.Context, tx *sql.Tx, userID, keepSession string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, keepSession); err != nil {
		return fmt.Errorf("identity: revoke sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_tokens WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("identity: revoke access_tokens: %w", err)
	}
	return nil
}

// User is one row of List.
type User struct {
	ID       string
	Username string
	Disabled bool
	// Source is LocalIssuer, or the issuer of the user's directory identity when there is one.
	Source string
}

// userColumns selects User's fields from users u.
const userColumns = `SELECT u.id, u.username, u.disabled, COALESCE((SELECT min(i.issuer)
	FROM identities i WHERE i.user_id = u.id AND i.issuer <> 'local'), 'local') FROM users u`

// Lookup returns the user with id, or ErrNoUser.
func Lookup(ctx context.Context, db *store.DB, id string) (User, error) {
	var u User
	err := db.Reader().QueryRowContext(ctx, userColumns+` WHERE u.id = $1`, id).Scan(&u.ID, &u.Username, &u.Disabled, &u.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	if err != nil {
		return User{}, fmt.Errorf("identity: read users: %w", err)
	}
	return u, nil
}

// List returns every user, ordered by username.
func List(ctx context.Context, db *store.DB) ([]User, error) {
	rows, err := db.Reader().QueryContext(ctx, userColumns+` ORDER BY u.username`)
	if err != nil {
		return nil, fmt.Errorf("identity: list users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Disabled, &u.Source); err != nil {
			return nil, fmt.Errorf("identity: list users: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("identity: list users: %w", err)
	}
	return out, nil
}

// ExternalAccounts decides what becomes of a person an external identity source (sso, ldap) vouches
// for whose (issuer, subject) no user holds.
type ExternalAccounts string

const (
	// ProvisionAccounts creates the user and its identity on first use. It is the default.
	ProvisionAccounts ExternalAccounts = "provision"
	// ExistingAccounts admits only identities linked to a user beforehand.
	ExistingAccounts ExternalAccounts = "existing"
)

// ErrExternalAccounts refuses a setting other than provision or existing; it never holds the value.
var ErrExternalAccounts = errors.New("must be provision or existing")

// ParseExternalAccounts reads the setting; empty means ProvisionAccounts.
func ParseExternalAccounts(v string) (ExternalAccounts, error) {
	switch ExternalAccounts(v) {
	case "", ProvisionAccounts:
		return ProvisionAccounts, nil
	case ExistingAccounts:
		return ExistingAccounts, nil
	}
	return "", ErrExternalAccounts
}

var (
	// ErrNoUsername refuses to create a user for an identity that names no username.
	ErrNoUsername = errors.New("identity: the identity names no username")
	// ErrIdentityTaken refuses to link an (issuer, subject) that a user already holds.
	ErrIdentityTaken = errors.New("identity: a user already holds this identity")
	// ErrLocalIssuer refuses an external operation on the local issuer.
	ErrLocalIssuer = errors.New("identity: the local issuer holds passwords, not external identities")
)

// UsernamePattern is what every username must match: a local one as given, an external one lowercased.
var UsernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ErrUsernameFormat refuses an external username that, lowercased, does not match UsernamePattern.
var ErrUsernameFormat = fmt.Errorf("identity: an external username, lowercased, must match %s", UsernamePattern)

// Provision returns the enabled holder of res's identity, else creates one with no password or role in one
// write transaction. A disabled holder is ErrDisabled; another user's username is ErrLinkRequired.
func Provision(ctx context.Context, db *store.DB, res Result) (string, error) {
	if res.Issuer == "" || res.Subject == "" || res.Issuer == LocalIssuer {
		return "", errors.New("identity: provisioning needs an external issuer and a subject")
	}
	// Outside the transaction only a found identity is final: the reads are not one snapshot.
	if id, err := FindUser(ctx, db, res); err == nil || errors.Is(err, ErrDisabled) {
		return id, err
	}
	var id string
	err := writeTx(ctx, db, func(tx *sql.Tx) error {
		var disabled bool
		err := tx.QueryRowContext(ctx, `SELECT u.id, u.disabled FROM identities i JOIN users u ON u.id = i.user_id
			WHERE i.issuer = $1 AND i.subject = $2`, res.Issuer, res.Subject).Scan(&id, &disabled)
		switch {
		case err == nil && disabled:
			return ErrDisabled
		case err == nil:
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("identity: read identities: %w", err)
		}
		id, err = createExternal(ctx, tx, res.Username, res.Issuer, res.Subject)
		return err
	})
	// Losing a race to a concurrent first use: the winner's committed user is the answer.
	if errors.Is(err, ErrLinkRequired) || errors.Is(err, ErrIdentityTaken) {
		if found, ferr := FindUser(ctx, db, res); ferr == nil || errors.Is(ferr, ErrDisabled) {
			return found, ferr
		}
	}
	return id, err
}

// CreateExternal adds a user whose only identity is (issuer, subject); it holds no password or role.
func CreateExternal(ctx context.Context, db *store.DB, username, issuer, subject string) (id string, err error) {
	if issuer == "" || subject == "" {
		return "", errors.New("identity: an external identity needs an issuer and a subject")
	}
	if issuer == LocalIssuer {
		return "", ErrLocalIssuer
	}
	err = writeTx(ctx, db, func(tx *sql.Tx) error {
		if err := identityFree(ctx, tx, issuer, subject); err != nil {
			return err
		}
		id, err = createExternal(ctx, tx, username, issuer, subject)
		return err
	})
	return id, err
}

// Link gives the user userID the identity (issuer, subject) inside tx. From then on the user's roles come
// from that source's groups, never from assignments.
func Link(ctx context.Context, tx *sql.Tx, userID, issuer, subject string) error {
	if issuer == "" || subject == "" {
		return errors.New("identity: an external identity needs an issuer and a subject")
	}
	if issuer == LocalIssuer {
		return ErrLocalIssuer
	}
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&ok); err != nil {
		return fmt.Errorf("identity: read users: %w", err)
	}
	if !ok {
		return ErrNoUser
	}
	if err := identityFree(ctx, tx, issuer, subject); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, $3)`, userID, issuer, subject); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrIdentityTaken
		}
		return fmt.Errorf("identity: link: %w", err)
	}
	return nil
}

func identityFree(ctx context.Context, tx *sql.Tx, issuer, subject string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM identities WHERE issuer = $1 AND subject = $2)`,
		issuer, subject).Scan(&taken); err != nil {
		return fmt.Errorf("identity: read identities: %w", err)
	}
	if taken {
		return ErrIdentityTaken
	}
	return nil
}

func createExternal(ctx context.Context, tx *sql.Tx, username, issuer, subject string) (string, error) {
	if username == "" {
		return "", ErrNoUsername
	}
	// Any non-ASCII byte is refused before the case change: Unicode case folding maps distinct names to one.
	for i := range len(username) {
		if username[i] >= utf8.RuneSelf {
			return "", ErrUsernameFormat
		}
	}
	username = FoldUsername(username)
	if !UsernamePattern.MatchString(username) {
		return "", ErrUsernameFormat
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, username).Scan(&taken); err != nil {
		return "", fmt.Errorf("identity: read users: %w", err)
	}
	if taken {
		return "", ErrLinkRequired
	}
	id, err := NewUserID()
	if err != nil {
		return "", err
	}
	// A concurrent transaction can take the username or the identity after the checks: the constraints refuse.
	if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, created_at) VALUES ($1, $2, $3)`, id, username, time.Now().Unix()); err != nil {
		if store.IsUniqueViolation(err) {
			return "", ErrLinkRequired
		}
		return "", fmt.Errorf("identity: create user: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, $3)`, id, issuer, subject); err != nil {
		if store.IsUniqueViolation(err) {
			return "", ErrIdentityTaken
		}
		return "", fmt.Errorf("identity: create identity: %w", err)
	}
	return id, nil
}

// writeTx runs change in one write transaction.
func writeTx(ctx context.Context, db *store.DB, change func(*sql.Tx) error) (err error) {
	tx, err := db.Writer().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = change(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// FoldUsername is the form a username is stored and looked up in: A to Z lowered, every other byte kept.
// Usernames are ASCII; this never depends on a database collation.
func FoldUsername(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
