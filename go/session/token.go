package session

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// Tokens creates and resolves personal access tokens: bound to a user, limited to scopes, expiring.
type Tokens struct {
	db  *store.DB
	now func() time.Time
}

// NewTokens returns the access-token store over db.
func NewTokens(db *store.DB) *Tokens { return &Tokens{db: db, now: time.Now} }

var (
	// ErrTokenNameTaken refuses a second token with the same name for one user.
	ErrTokenNameTaken = errors.New("session: the user already has a token with that name")
	// ErrNoToken is the one answer to an unknown token id and to another user's.
	ErrNoToken = errors.New("session: no such access token")
)

// TokenInfo describes an access token; it never carries the token. CreatedAt is zero when not recorded.
type TokenInfo struct {
	ID        string
	Name      string
	Scopes    []string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Create issues a token for an enabled user and returns it with its id; only its hash is stored. Callers
// check that each scope is declared in roles.yaml; an undeclared scope grants nothing.
func (t *Tokens) Create(ctx context.Context, userID, name string, scopes []string, ttl time.Duration) (token, id string, err error) {
	if name == "" || len(name) > 64 {
		return "", "", errors.New("session: a token needs a name of 1 to 64 characters")
	}
	if len(scopes) == 0 {
		return "", "", errors.New("session: a token needs at least one scope")
	}
	for _, s := range scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return "", "", fmt.Errorf("session: malformed scope %q", s)
		}
	}
	if ttl <= 0 {
		return "", "", errors.New("session: a token needs a positive lifetime")
	}
	token, hash, err := newToken()
	if err != nil {
		return "", "", err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	id = hex.EncodeToString(raw[:])
	now := t.now()
	w := t.db.Writer()
	// The user row is held until the insert commits: a concurrent disable then revokes this token too.
	res, err := w.ExecContext(ctx, `INSERT INTO access_tokens (id, token_hash, user_id, name, scopes, created_at, expires_at)
		SELECT $1, $2, id, $3, $4, $5, $6 FROM users WHERE id = $7 AND disabled = FALSE`+t.db.ForShare()+` ON CONFLICT DO NOTHING`,
		id, hash, name, strings.Join(scopes, " "), now.Unix(), now.Add(ttl).Unix(), userID)
	if err != nil {
		return "", "", fmt.Errorf("session: create token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", "", fmt.Errorf("session: create token: %w", err)
	} else if n == 1 {
		return token, id, nil
	}
	var enabled bool
	if err := w.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND disabled = FALSE)`, userID).Scan(&enabled); err != nil {
		return "", "", fmt.Errorf("session: create token: %w", err)
	}
	if enabled {
		return "", "", ErrTokenNameTaken
	}
	return "", "", errors.New("session: no enabled user with that id")
}

// List returns the user's tokens, ordered by name.
func (t *Tokens) List(ctx context.Context, userID string) ([]TokenInfo, error) {
	rows, err := t.db.Reader().QueryContext(ctx, `SELECT id, name, scopes, created_at, expires_at FROM access_tokens
		WHERE user_id = $1 ORDER BY name`, userID)
	if err != nil {
		return nil, fmt.Errorf("session: list tokens: %w", err)
	}
	defer rows.Close()
	var out []TokenInfo
	for rows.Next() {
		var ti TokenInfo
		var scopes string
		var created sql.NullInt64
		var expires int64
		if err := rows.Scan(&ti.ID, &ti.Name, &scopes, &created, &expires); err != nil {
			return nil, fmt.Errorf("session: list tokens: %w", err)
		}
		ti.Scopes, ti.ExpiresAt = strings.Fields(scopes), time.Unix(expires, 0)
		if created.Valid {
			ti.CreatedAt = time.Unix(created.Int64, 0)
		}
		out = append(out, ti)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("session: list tokens: %w", err)
	}
	return out, nil
}

// Revoke deletes the user's token with id; any other id, including another user's, is ErrNoToken.
func (t *Tokens) Revoke(ctx context.Context, userID, id string) error {
	res, err := t.db.Writer().ExecContext(ctx, `DELETE FROM access_tokens WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("session: revoke token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("session: revoke token: %w", err)
	} else if n == 0 {
		return ErrNoToken
	}
	return nil
}

// Resolve returns the token's user principal, carrying the token's scopes and the user's current roles.
func (t *Tokens) Resolve(ctx context.Context, token string) (principal.Principal, error) {
	if !wellFormed(token) {
		return principal.Principal{}, ErrInvalid
	}
	var p principal.Principal
	var scopes string
	var expires int64
	var disabled bool
	err := t.db.Reader().QueryRowContext(ctx, `SELECT u.id, u.username, u.disabled, a.scopes, a.expires_at
		FROM access_tokens a JOIN users u ON u.id = a.user_id WHERE a.token_hash = $1`, hashOf(token)).
		Scan(&p.UserID, &p.Username, &disabled, &scopes, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return principal.Principal{}, ErrInvalid
	}
	if err != nil {
		return principal.Principal{}, fmt.Errorf("session: read token: %w", err)
	}
	// A token without scopes would carry the user's full permissions: refuse it.
	p.Scopes = strings.Fields(scopes)
	if disabled || t.now().Unix() >= expires || len(p.Scopes) == 0 {
		return principal.Principal{}, ErrInvalid
	}
	if p.Roles, err = acl.UserRoles(ctx, t.db, p.UserID); err != nil {
		return principal.Principal{}, err
	}
	p.Kind = principal.User
	return p, nil
}
