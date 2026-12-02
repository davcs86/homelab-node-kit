package local_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

var pw = strings.Repeat("correct horse ", 2)

func TestLoginClosedUntilFirstUser(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	src := local.NewSource(db)
	if src.Name() != identity.LocalIssuer {
		t.Fatalf("Name = %q", src.Name())
	}
	if _, err := src.Authenticate(ctx, "ana", pw); !errors.Is(err, identity.ErrLoginClosed) {
		t.Fatalf("login before any user: err = %v, want ErrLoginClosed", err)
	}
	id, err := local.Create(ctx, db, "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := src.Authenticate(ctx, "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	if res.Issuer != identity.LocalIssuer || res.Subject != id || res.Username != "ana" {
		t.Fatalf("result = %+v", res)
	}
}

func TestWrongPasswordUnknownUserAndDisabledLookAlike(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	src := local.NewSource(db)
	if _, err := local.Create(ctx, db, "ana", pw); err != nil {
		t.Fatal(err)
	}
	ben, err := local.Create(ctx, db, "ben", pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ben, true); err != nil {
		t.Fatal(err)
	}
	for name, try := range map[string][2]string{
		"wrong password": {"ana", pw + "x"},
		"unknown user":   {"cara", pw},
		"disabled user":  {"ben", pw},
		"empty password": {"ana", ""},
		"over the cap":   {"ana", strings.Repeat("a", 4096)},
	} {
		if _, err := src.Authenticate(ctx, try[0], try[1]); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Errorf("%s: err = %v, want ErrInvalidCredentials", name, err)
		}
	}
}

func TestPasswordIsStoredAsArgon2idPHC(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", pw); err != nil {
		t.Fatal(err)
	}
	var h string
	if err := db.Reader().QueryRowContext(ctx, "SELECT secret_hash FROM identities WHERE issuer = 'local'").Scan(&h); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=") || strings.Contains(h, pw) || len(strings.Split(h, "$")) != 6 {
		t.Fatalf("stored hash %q is not a PHC argon2id string", h)
	}
}

func TestCreateAndSetPasswordRules(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("a", 15)); err == nil {
		t.Fatal("15-character password accepted")
	}
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("a", local.MaxPasswordLen+1)); err == nil {
		t.Fatal("password over the cap accepted")
	}
	for _, bad := range []string{"", "has space", "a/b", strings.Repeat("a", 65)} {
		if _, err := local.Create(ctx, db, bad, pw); err == nil {
			t.Errorf("username %q accepted", bad)
		}
	}
	id, err := local.Create(ctx, db, "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.Create(ctx, db, "ANA", pw); err == nil {
		t.Fatal("username differing only in case accepted")
	}

	next := strings.Repeat("n", 16)
	if err := local.ChangePassword(ctx, db, id, "short", ""); err == nil {
		t.Fatal("short reset accepted")
	}
	if err := local.ChangePassword(ctx, db, "nobody", next, ""); !errors.Is(err, identity.ErrNoUser) {
		t.Fatalf("reset for unknown user: %v", err)
	}
	if _, err := db.Writer().ExecContext(ctx, "INSERT INTO sessions (token_hash, user_id, source, expires_at) VALUES ('h', $1, 'local', 1)", id); err != nil {
		t.Fatal(err)
	}
	if err := local.ChangePassword(ctx, db, id, next, ""); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions after a reset: %d, %v", n, err)
	}
	src := local.NewSource(db)
	if _, err := src.Authenticate(ctx, "ana", pw); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	if _, err := src.Authenticate(ctx, "ana", next); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, db *store.DB, q string) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(context.Background(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPasswordMinimumCountsCharacters(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	short := strings.Repeat("é", 15) // 15 characters, 30 bytes
	if _, err := local.Create(ctx, db, "ana", short); err == nil {
		t.Fatal("15-character multi-byte password accepted")
	}
	id, err := local.Create(ctx, db, "ana", short+"é")
	if err != nil {
		t.Fatalf("16-character multi-byte password refused: %v", err)
	}
	if err := local.ChangePassword(ctx, db, id, short, ""); err == nil {
		t.Fatal("15-character multi-byte reset accepted")
	}
}

func TestResetRevokesAccessTokens(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := local.Create(ctx, db, "ana", pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := session.NewTokens(db).Create(ctx, id, "laptop", []string{"reports.read"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := local.ChangePassword(ctx, db, id, strings.Repeat("n", 16), ""); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, "SELECT count(*) FROM access_tokens"); n != 0 {
		t.Fatalf("%d access tokens survive a reset", n)
	}
}

func TestCreateWithRoleIsAtomic(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", pw, "owner"); !errors.Is(err, acl.ErrUnknownRole) {
		t.Fatalf("unknown role: err = %v", err)
	}
	if u, i, a := count(t, db, "SELECT count(*) FROM users"), count(t, db, "SELECT count(*) FROM identities"), count(t, db, "SELECT count(*) FROM assignments"); u+i+a != 0 {
		t.Fatalf("unknown role left rows: %d users, %d identities, %d assignments", u, i, a)
	}
	id, err := local.Create(ctx, db, "ana", pw, "editor")
	if err != nil {
		t.Fatal(err)
	}
	if roles, err := acl.UserRoles(ctx, db, id); err != nil || len(roles) != 1 || roles[0] != "editor" {
		t.Fatalf("roles = %v, %v", roles, err)
	}
}
