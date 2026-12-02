// Package session holds sign-in sessions and personal access tokens as SHA-256 hashes of random tokens.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/store"
)

const tokenBytes = 32

var (
	// ErrInvalid is the one answer to an unknown, expired or malformed token, or a disabled user's.
	ErrInvalid         = errors.New("session: invalid or expired token")
	errNoInternalToken = errors.New("session: a session token needs the internal token")
)

// newToken returns a random token and the hash that is stored in its place.
func newToken() (token, hash string, err error) {
	var b [tokenBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, hashOf(token), nil
}

func decode(token string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(token) }

// TokenHash is the stored form of a session or access token.
func TokenHash(token string) string { return hashOf(token) }

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// wellFormed rejects anything that newToken could not have produced before it reaches the database.
// The length check matters: the decoder skips CR and LF.
func wellFormed(token string) bool {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	b, err := decode(token)
	return err == nil && len(b) == tokenBytes
}

// Manager creates and resolves sessions. As an rpc.Authenticator it reads SessionHeader, and only on
// a request that also carries the internal token: sessions reach the API through the UI server only.
type Manager struct {
	db       *store.DB
	internal *rpc.InternalToken
	ttl      time.Duration
	now      func() time.Time
}

var _ rpc.Authenticator = (*Manager)(nil)

// NewManager returns a manager whose sessions last ttl.
func NewManager(db *store.DB, internal *rpc.InternalToken, ttl time.Duration) (*Manager, error) {
	if db == nil || internal == nil {
		return nil, errors.New("session: a manager needs a database and the internal token")
	}
	if ttl <= 0 {
		return nil, errors.New("session: the session lifetime must be positive")
	}
	return &Manager{db: db, internal: internal, ttl: ttl, now: time.Now}, nil
}

// Create starts a session for an enabled user and returns its token, which is not stored, and when it
// expires. source names the identity source that signed the user in.
func (m *Manager) Create(ctx context.Context, userID, source string) (string, time.Time, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := m.now()
	expires := time.Unix(now.Add(m.ttl).Unix(), 0)
	w := m.db.Writer()
	if _, err := w.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now.Unix()); err != nil {
		return "", time.Time{}, fmt.Errorf("session: purge expired: %w", err)
	}
	// The user row is held until the insert commits: a concurrent disable then revokes this session too.
	res, err := w.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, source, expires_at)
		SELECT $1, id, $2, $3 FROM users WHERE id = $4 AND disabled = FALSE`+m.db.ForShare(), hash, source, expires.Unix(), userID)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("session: create: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", time.Time{}, errors.New("session: no enabled user with that id")
	}
	return token, expires, nil
}

// Resolve returns the user principal of a live session, with roles read now.
func (m *Manager) Resolve(ctx context.Context, token string) (principal.Principal, error) {
	if !wellFormed(token) {
		return principal.Principal{}, ErrInvalid
	}
	var p principal.Principal
	var expires int64
	var disabled bool
	err := m.db.Reader().QueryRowContext(ctx, `SELECT u.id, u.username, u.disabled, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1`, hashOf(token)).Scan(&p.UserID, &p.Username, &disabled, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return principal.Principal{}, ErrInvalid
	}
	if err != nil {
		return principal.Principal{}, fmt.Errorf("session: read: %w", err)
	}
	if disabled || m.now().Unix() >= expires {
		return principal.Principal{}, ErrInvalid
	}
	if p.Roles, err = acl.UserRoles(ctx, m.db, p.UserID); err != nil {
		return principal.Principal{}, err
	}
	p.Kind, p.Session = principal.User, true
	return p, nil
}

// Revoke ends the session token belongs to; an unknown token is not an error.
func (m *Manager) Revoke(ctx context.Context, token string) error {
	if _, err := m.db.Writer().ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, hashOf(token)); err != nil {
		return fmt.Errorf("session: revoke: %w", err)
	}
	return nil
}

// Authenticate resolves SessionHeader. ok is false without that header; with it, the request must
// also carry the internal token, and the session must resolve.
func (m *Manager) Authenticate(ctx context.Context, h http.Header) (principal.Principal, bool, error) {
	v := h.Values(rpc.SessionHeader)
	switch {
	case len(v) == 0:
		return principal.Principal{}, false, nil
	case len(v) > 1:
		return principal.Principal{}, false, ErrInvalid
	case !m.internal.Valid(h):
		return principal.Principal{}, false, errNoInternalToken
	}
	p, err := m.Resolve(ctx, v[0])
	if err != nil {
		return principal.Principal{}, false, err
	}
	return p, true, nil
}
