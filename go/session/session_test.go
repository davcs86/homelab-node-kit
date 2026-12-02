package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/store"
)

const internalToken = "0123456789abcdef0123456789abcdef"

type fixture struct {
	db  *store.DB
	m   *Manager
	now time.Time
	uid string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, _ := kittest.Open(t)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, m: m, now: time.Unix(1_900_000_000, 0)}
	m.now = func() time.Time { return f.now }
	f.uid, err = local.Create(context.Background(), db, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	if err := acl.Assign(context.Background(), db, f.uid, "reader"); err != nil {
		t.Fatal(err)
	}
	return f
}

// setDisabled flips the flag alone; revoking on disable belongs to useradmin, which imports this package.
func (f *fixture) setDisabled(disabled bool) error {
	_, err := f.db.Writer().Exec(`UPDATE users SET disabled = $1 WHERE id = $2`, disabled, f.uid)
	return err
}

func TestSessionStoredAsHash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tok, _, err := f.m.Create(ctx, f.uid, identity.LocalIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := decode(tok); err != nil || len(raw) != 32 {
		t.Fatalf("token is not 32 random bytes: %d, %v", len(raw), err)
	}
	var stored string
	if err := f.db.Reader().QueryRowContext(ctx, "SELECT token_hash FROM sessions").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(tok))
	if stored != hex.EncodeToString(sum[:]) || strings.Contains(stored, tok) {
		t.Fatalf("stored %q, want the SHA-256 of the token", stored)
	}
	p, err := f.m.Resolve(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != principal.User || p.UserID != f.uid || p.Username != "ana" || !slices.Equal(p.Roles, []string{"reader"}) {
		t.Fatalf("principal = %+v", p)
	}
	if _, err := f.m.Resolve(ctx, stored); err == nil {
		t.Fatal("the stored hash works as a token")
	}
}

func TestSessionExpiresAndRevokes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tok, expires, err := f.m.Create(ctx, f.uid, identity.LocalIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if !expires.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("expires %v, want %v", expires, f.now.Add(time.Hour))
	}
	f.now = f.now.Add(time.Hour - time.Second)
	if _, err := f.m.Resolve(ctx, tok); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	f.now = f.now.Add(time.Second)
	if _, err := f.m.Resolve(ctx, tok); err == nil {
		t.Fatal("expired session resolved")
	}

	tok, _, err = f.m.Create(ctx, f.uid, identity.LocalIssuer)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 1 {
		t.Fatalf("expired session not purged on create: %d, %v", n, err)
	}
	if err := f.m.Revoke(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Resolve(ctx, tok); err == nil {
		t.Fatal("revoked session resolved")
	}
}

func TestCreateRefusesDisabledUser(t *testing.T) {
	f := newFixture(t)
	if err := f.setDisabled(true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.m.Create(context.Background(), f.uid, identity.LocalIssuer); err == nil {
		t.Fatal("session created for a disabled user")
	}
}

func TestAuthenticateNeedsTheInternalToken(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tok, _, err := f.m.Create(ctx, f.uid, identity.LocalIssuer)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	if _, ok, err := f.m.Authenticate(ctx, h); ok || err != nil {
		t.Fatalf("no session header: ok=%v err=%v", ok, err)
	}
	h.Set(rpc.SessionHeader, tok)
	if _, ok, err := f.m.Authenticate(ctx, h); ok || err == nil {
		t.Fatal("session accepted without the internal token")
	}
	h.Set("Authorization", "Bearer "+internalToken)
	p, ok, err := f.m.Authenticate(ctx, h)
	if !ok || err != nil || p.UserID != f.uid {
		t.Fatalf("got %+v ok=%v err=%v", p, ok, err)
	}
	h.Add(rpc.SessionHeader, tok)
	if _, ok, err := f.m.Authenticate(ctx, h); ok || err == nil {
		t.Fatal("two session headers accepted")
	}
}

func TestNewManagerRefusesMissingParts(t *testing.T) {
	db, _ := kittest.Open(t)
	internal, _ := rpc.InternalTokenAuthenticator(internalToken)
	if _, err := NewManager(db, nil, time.Hour); err == nil {
		t.Fatal("nil internal token accepted")
	}
	if _, err := NewManager(db, internal, 0); err == nil {
		t.Fatal("zero TTL accepted")
	}
}

func TestAccessTokenStoredAsHashWithScopesAndExpiry(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tokens := NewTokens(f.db)
	tokens.now = func() time.Time { return f.now }
	tok, _, err := tokens.Create(ctx, f.uid, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var stored, scopes string
	if err := f.db.Reader().QueryRowContext(ctx, "SELECT token_hash, scopes FROM access_tokens").Scan(&stored, &scopes); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(tok))
	if stored != hex.EncodeToString(sum[:]) {
		t.Fatal("access token not stored as its SHA-256")
	}
	p, err := tokens.Resolve(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != f.uid || !slices.Equal(p.Scopes, []string{"reports.read"}) || !slices.Equal(p.Roles, []string{"reader"}) {
		t.Fatalf("principal = %+v", p)
	}
	if _, _, err := tokens.Create(ctx, f.uid, "laptop", []string{"reports.read"}, time.Hour); err == nil {
		t.Fatal("duplicate token name accepted")
	}
	if _, _, err := tokens.Create(ctx, f.uid, "other", nil, time.Hour); err == nil {
		t.Fatal("token without scopes accepted")
	}
	if _, _, err := tokens.Create(ctx, f.uid, "other", []string{"reports.read"}, 0); err == nil {
		t.Fatal("token without expiry accepted")
	}
	if err := f.setDisabled(true); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.Resolve(ctx, tok); err == nil {
		t.Fatal("token of a disabled user resolved")
	}
	if err := f.setDisabled(false); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	if _, err := tokens.Resolve(ctx, tok); err == nil {
		t.Fatal("expired access token resolved")
	}
}

func TestOnlyASessionPrincipalIsMarkedSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stok, _, err := f.m.Create(ctx, f.uid, identity.LocalIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := f.m.Resolve(ctx, stok); err != nil || !p.Session {
		t.Fatalf("session principal %+v, %v: want Session", p, err)
	}
	tokens := NewTokens(f.db)
	atok, _, err := tokens.Create(ctx, f.uid, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := tokens.Resolve(ctx, atok); err != nil || p.Session {
		t.Fatalf("access-token principal %+v, %v: want not Session", p, err)
	}
}

func TestAccessTokensListAndRevokeByIDForTheirOwnerOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tokens := NewTokens(f.db)
	tokens.now = func() time.Time { return f.now }
	ben, err := local.Create(ctx, f.db, "ben", strings.Repeat("q", 16))
	if err != nil {
		t.Fatal(err)
	}
	tok, id, err := tokens.Create(ctx, f.uid, "laptop", []string{"reports.read", "reports.write"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || strings.Contains(tok, id) || strings.Contains(id, tok) {
		t.Fatalf("id %q is empty or part of the token", id)
	}
	if _, _, err := tokens.Create(ctx, f.uid, "laptop", []string{"reports.read"}, time.Hour); !errors.Is(err, ErrTokenNameTaken) {
		t.Fatalf("duplicate name: err = %v, want ErrTokenNameTaken", err)
	}
	list, err := tokens.List(ctx, f.uid)
	if err != nil {
		t.Fatal(err)
	}
	want := []TokenInfo{{ID: id, Name: "laptop", Scopes: []string{"reports.read", "reports.write"},
		CreatedAt: f.now, ExpiresAt: f.now.Add(time.Hour)}}
	if len(list) != 1 || list[0].ID != want[0].ID || list[0].Name != want[0].Name || !slices.Equal(list[0].Scopes, want[0].Scopes) ||
		!list[0].CreatedAt.Equal(want[0].CreatedAt) || !list[0].ExpiresAt.Equal(want[0].ExpiresAt) {
		t.Fatalf("List = %+v, want %+v", list, want)
	}
	if other, err := tokens.List(ctx, ben); err != nil || len(other) != 0 {
		t.Fatalf("another user's list = %+v, %v", other, err)
	}
	if err := tokens.Revoke(ctx, ben, id); !errors.Is(err, ErrNoToken) {
		t.Fatalf("revoke by another user: err = %v, want ErrNoToken", err)
	}
	if err := tokens.Revoke(ctx, f.uid, "no-such-id"); !errors.Is(err, ErrNoToken) {
		t.Fatalf("revoke unknown id: err = %v, want ErrNoToken", err)
	}
	if _, err := tokens.Resolve(ctx, tok); err != nil {
		t.Fatalf("a refused revoke ended the token: %v", err)
	}
	if err := tokens.Revoke(ctx, f.uid, id); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.Resolve(ctx, tok); err == nil {
		t.Fatal("revoked token resolved")
	}
}
