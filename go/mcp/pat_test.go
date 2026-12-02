package mcp

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
)

// TestPATBoundToUserAndScopes: a token acts as its user, with that user's grants, within its scopes.
func TestPATBoundToUserAndScopes(t *testing.T) {
	e := newEnv(t, envOptions{})
	ctx := context.Background()
	alice, bob := e.localUser(t, "alice-test"), e.localUser(t, "bob-test")
	if err := acl.Grant(ctx, e.db, alice, "report", "r1", "reader"); err != nil {
		t.Fatal(err)
	}
	if err := acl.Grant(ctx, e.db, bob, "report", "r2", "editor"); err != nil {
		t.Fatal(err)
	}
	aliceToken, _ := e.pat(t, alice, "reports.read")
	bobToken, _ := e.pat(t, bob, "reports.read")
	if ids := reportIDs(t, e.listReports(t, aliceToken)); !slices.Equal(ids, []string{"r1"}) {
		t.Fatalf("alice's token sees %v, want [r1]", ids)
	}
	if ids := reportIDs(t, e.listReports(t, bobToken)); !slices.Equal(ids, []string{"r2"}) {
		t.Fatalf("bob's token sees %v, want [r2]", ids)
	}
	// Bob's editor grant also holds report:read, but a token scoped to users only does not.
	narrow, _ := e.pat(t, bob, "users.read")
	if r := e.listReports(t, narrow); !r.isError {
		t.Fatalf("a users.read token listed reports: %+v", r)
	}
	// The token carries the user's current roles: a role assigned now applies at once.
	if err := acl.Assign(ctx, e.db, alice, "reader"); err != nil {
		t.Fatal(err)
	}
	if ids := reportIDs(t, e.listReports(t, aliceToken)); len(ids) != 3 {
		t.Fatalf("after the assignment alice's token sees %v", ids)
	}
}

func TestRevokedPATDenied(t *testing.T) {
	e := newEnv(t, envOptions{})
	id := e.localUser(t, "reader-revoked", "reader")
	token, tokenID := e.pat(t, id, "reports.read")
	reportIDs(t, e.listReports(t, token))
	if err := e.tokens.Revoke(context.Background(), id, tokenID); err != nil {
		t.Fatal(err)
	}
	r := e.listReports(t, token)
	if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("status %d, challenge %q", r.status, r.header.Get("WWW-Authenticate"))
	}
	// A disabled user's tokens stop too.
	other, _ := e.pat(t, id, "reports.read")
	if _, err := e.db.Writer().Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if r := e.listReports(t, other); r.status != http.StatusUnauthorized {
		t.Fatalf("disabled user: status %d", r.status)
	}
	if n := e.svc.Calls(refv1connect.ReportServiceListReportsProcedure); n != 1 {
		t.Fatalf("the method ran %d times, want 1", n)
	}
}

func TestBearerSchemeIsCaseInsensitive(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-case", "reader"), "reports.read")
	h := http.Header{"Authorization": {"bEaReR " + token}}
	pat, _ := NewPATVerifier(e.tokens)
	if p, ok, err := pat.Authenticate(context.Background(), h); err != nil || !ok || p.Username != "reader-case" {
		t.Fatalf("ok %t, err %v", ok, err)
	}
}

func TestPATStoreFailureIs503(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-db", "reader"), "reports.read")
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	if r := e.listReports(t, token); r.status != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", r.status)
	}
}
