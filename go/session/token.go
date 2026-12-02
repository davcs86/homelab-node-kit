package session

import (
	"context"
	"database/sql"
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

// Create issues a token for an enabled user and returns it; only its hash is stored. Callers check
// that each scope is declared in roles.yaml; an undeclared scope grants nothing.
func (t *Tokens) Create(ctx context.Context, userID, name string, scopes []string, ttl time.Duration) (string, error) {
	if name == "" || len(name) > 64 {
		return "", errors.New("session: a token needs a name of 1 to 64 characters")
	}
	if len(scopes) == 0 {
		return "", errors.New("session: a token needs at least one scope")
	}
	for _, s := range scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return "", fmt.Errorf("session: malformed scope %q", s)
		}
	}
	if ttl <= 0 {
		return "", errors.New("session: a token needs a positive lifetime")
	}
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	res, err := t.db.Writer().ExecContext(ctx, `INSERT INTO access_tokens (token_hash, user_id, name, scopes, expires_at)
		SELECT ?, id, ?, ?, ? FROM users WHERE id = ? AND disabled = 0`,
		hash, name, strings.Join(scopes, " "), t.now().Add(ttl).Unix(), userID)
	if err != nil {
		return "", fmt.Errorf("session: create token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", errors.New("session: no enabled user with that id")
	}
	return token, nil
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
		FROM access_tokens a JOIN users u ON u.id = a.user_id WHERE a.token_hash = ?`, hashOf(token)).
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
