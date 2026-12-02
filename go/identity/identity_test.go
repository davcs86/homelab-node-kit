package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
)

func count(t *testing.T, db *store.DB, table string) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDirectoryLoginCollidingWithLocalUsernameIsRefused(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	if _, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ana", "ANA"} {
		_, err := identity.FindUser(ctx, db, identity.Result{Issuer: "https://sso.example.test", Subject: "sub-1", Username: name})
		if !errors.Is(err, identity.ErrLinkRequired) {
			t.Fatalf("%s: err = %v, want ErrLinkRequired", name, err)
		}
	}
	if u, i := count(t, db, "users"), count(t, db, "identities"); u != 1 || i != 1 {
		t.Fatalf("refused login wrote rows: %d users, %d identities", u, i)
	}
}

func TestFindUserByIssuerAndSubjectOnly(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	res, err := local.NewSource(db).Authenticate(ctx, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	got, err := identity.FindUser(ctx, db, res)
	if err != nil || got != id {
		t.Fatalf("FindUser = %q, %v; want %q", got, err, id)
	}
	// A local result naming the username but not the identity finds nobody.
	if _, err := identity.FindUser(ctx, db, identity.Result{Issuer: identity.LocalIssuer, Subject: "ana", Username: "ana"}); err == nil {
		t.Fatal("found a user by username")
	}
	if err := identity.SetDisabled(ctx, db, "ana", true); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.FindUser(ctx, db, res); !errors.Is(err, identity.ErrDisabled) {
		t.Fatalf("disabled user: err = %v", err)
	}
}

func TestDisableRevokesAccessTokens(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	id, err := local.Create(ctx, db, "ana", strings.Repeat("p", 16))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := session.NewTokens(db).Create(ctx, id, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.SetDisabled(ctx, db, "ana", true); err != nil {
		t.Fatal(err)
	}
	if err := identity.SetDisabled(ctx, db, "ana", false); err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewTokens(db).Resolve(ctx, tok); err == nil {
		t.Fatal("an access token survives disable and enable")
	}
	if n := count(t, db, "access_tokens"); n != 0 {
		t.Fatalf("%d access tokens after disable", n)
	}
}

func TestSetDisabledUnknownUser(t *testing.T) {
	db, _ := kittest.Open(t)
	if err := identity.SetDisabled(context.Background(), db, "nobody", true); !errors.Is(err, identity.ErrNoUser) {
		t.Fatalf("err = %v", err)
	}
}
