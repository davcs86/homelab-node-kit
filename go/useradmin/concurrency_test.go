package useradmin_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// together runs fs at once, released by one signal so that their transactions overlap.
func together(fs ...func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, f := range fs {
		wg.Go(func() { <-start; f() })
	}
	close(start)
	wg.Wait()
}

func TestManagersRemovingEachOtherConcurrentlyKeepOne(t *testing.T) {
	db, _ := kittest.OpenWith(t, kittest.AdminRolesYAML)
	ctx := context.Background()
	admin := useradmin.New(db, acl.RoleSet{}, nil)
	ana, ben := create(t, db, "ana", "admin"), create(t, db, "ben", "admin")
	managers := `SELECT count(*) FROM users u JOIN assignments a ON a.user_id = u.id
		WHERE a.role = 'admin' AND u.disabled = FALSE`
	for round := range 40 {
		var errAna, errBen error
		if round%2 == 0 {
			together(
				func() { errAna = admin.SetDisabled(ctx, useradmin.UserActor(ana), ben, true) },
				func() { errBen = admin.SetDisabled(ctx, useradmin.UserActor(ben), ana, true) })
		} else {
			together(
				func() { errAna = admin.RevokeRole(ctx, useradmin.UserActor(ana), ben, "admin") },
				func() { errBen = admin.RevokeRole(ctx, useradmin.UserActor(ben), ana, "admin") })
		}
		refused := errors.Is(errAna, useradmin.ErrLastManager) != errors.Is(errBen, useradmin.ErrLastManager)
		if !refused || (errAna != nil && errBen != nil) {
			t.Fatalf("round %d: ana's change %v, ben's change %v: want one refused with ErrLastManager", round, errAna, errBen)
		}
		if n := count(t, db, managers); n != 1 {
			t.Fatalf("round %d: %d enabled managers, want 1", round, n)
		}
		for _, id := range []string{ana, ben} {
			if err := admin.SetDisabled(ctx, useradmin.HostOperator, id, false); err != nil {
				t.Fatal(err)
			}
			if err := admin.AssignRole(ctx, useradmin.HostOperator, id, "admin"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDisableRevokesSessionsAndTokensCreatedConcurrently(t *testing.T) {
	db, _ := kittest.Open(t)
	ctx := context.Background()
	internal, err := rpc.InternalTokenAuthenticator("test-internal-token-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokens, admin := session.NewTokens(db), useradmin.New(db, acl.RoleSet{}, nil)
	id := create(t, db, "ana")
	for round := range 60 {
		together(
			func() { _, _, _ = sessions.Create(ctx, id, "local") },
			func() { _, _, _ = tokens.Create(ctx, id, "t", []string{"reports.read"}, time.Hour) },
			func() {
				if err := admin.SetDisabled(ctx, useradmin.HostOperator, id, true); err != nil {
					t.Error(err)
				}
			})
		if n := count(t, db, "SELECT count(*) FROM sessions") + count(t, db, "SELECT count(*) FROM access_tokens"); n != 0 {
			t.Fatalf("round %d: a disabled user keeps %d sessions and access tokens", round, n)
		}
		if err := admin.SetDisabled(ctx, useradmin.HostOperator, id, false); err != nil {
			t.Fatal(err)
		}
	}
}
