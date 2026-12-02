package sessionsvc

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// The test tenant is "ref": its role groups are ref-<role>.
const (
	ssoIssuer = "https://sso.example.test"
	prefix    = "ref-"
)

type oidcEnv struct {
	db     *store.DB
	client identityv1connect.SessionServiceClient
}

func newOIDCEnv(t *testing.T, authMode string, accounts identity.ExternalAccounts) *oidcEnv {
	t.Helper()
	db, roles := kittest.OpenWith(t, kittest.AdminRolesYAML)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	svc, err := New(db, local.NewSource(db), sessions, roles, authMode, log,
		WithOIDC(OIDC{Issuer: ssoIssuer, GroupPrefix: prefix, Accounts: accounts}))
	if err != nil {
		t.Fatal(err)
	}
	methods := maps.Clone(identityv1.Methods)
	chain := rpc.NewHandler(methods, []rpc.Authenticator{internal, sessions}, acl.NewAuthorizer(db, roles), rpc.WithLogger(log))
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewSessionServiceHandler(svc, chain))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &oidcEnv{db: db, client: identityv1connect.NewSessionServiceClient(srv.Client(), srv.URL)}
}

func (e *oidcEnv) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := e.db.Reader().QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// wrote is the number of rows in every table a sign-in or a link writes.
func (e *oidcEnv) wrote(t *testing.T) int {
	return e.count(t, "users") + e.count(t, "identities") + e.count(t, "sessions") + e.count(t, "directory_roles")
}

func person(sub, username string, groups ...string) *identityv1.CreateOIDCSessionRequest {
	return &identityv1.CreateOIDCSessionRequest{Issuer: ssoIssuer, Subject: sub, Username: username, Groups: groups}
}

func (e *oidcEnv) create(msg *identityv1.CreateOIDCSessionRequest) (*identityv1.CreateOIDCSessionResponse, error) {
	res, err := e.client.CreateOIDCSession(context.Background(), internalReq(msg))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (e *oidcEnv) whoAmI(t *testing.T, token string) *identityv1.User {
	t.Helper()
	res, err := e.client.WhoAmI(context.Background(), userReq(token, &identityv1.WhoAmIRequest{}))
	if err != nil {
		t.Fatalf("WhoAmI: %v", err)
	}
	return res.Msg.GetUser()
}

func TestFirstLoginCreatesUserWithRoleFromGroup(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, "")
	res, err := e.create(person("sub-ana", "Ana", "ref-editor", "other-admin", "staff"))
	if err != nil {
		t.Fatal(err)
	}
	u := res.GetUser()
	if u.GetUsername() != "ana" || !slices.Equal(u.GetRoles(), []string{"editor"}) || !slices.Contains(u.GetPermissions(), "report:write") {
		t.Fatalf("user %+v", u)
	}
	if who := e.whoAmI(t, res.GetSessionToken()); !slices.Equal(who.GetRoles(), []string{"editor"}) {
		t.Fatalf("session roles %v", who.GetRoles())
	}
	again, err := e.create(person("sub-ana", "Ana", "ref-editor"))
	if err != nil || again.GetUser().GetId() != u.GetId() || e.count(t, "users") != 1 {
		t.Fatalf("second sign-in: %+v, %v, %d users", again, err, e.count(t, "users"))
	}
}

func TestNoRoleGroupIsRefusedAndCreatesNothing(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, "")
	for name, groups := range map[string][]string{
		"no group":                 nil,
		"another tenant's group":   {"other-admin", "other-reader"},
		"an unknown role":          {"ref-nobody"},
		"a role name with no tag":  {"admin"},
		"the prefix in other case": {"REF-admin"},
	} {
		_, err := e.create(person("sub-"+strings.ReplaceAll(name, " ", "-"), "p", groups...))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v, want permission denied", name, err)
		}
	}
	if n := e.wrote(t); n != 0 {
		t.Fatalf("refusals wrote %d rows", n)
	}
}

// TestGroupRemovalTakesEffectAtNextLogin: the next sign-in records the groups held then, and every session of
// that user reads them from then on; until it, an earlier session keeps the roles of the sign-in before.
func TestGroupRemovalTakesEffectAtNextLogin(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, "")
	first, err := e.create(person("sub-ana", "ana", "ref-editor", "ref-reader"))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.whoAmI(t, first.GetSessionToken()).GetRoles(); !slices.Equal(got, []string{"editor", "reader"}) {
		t.Fatalf("before: %v", got)
	}
	second, err := e.create(person("sub-ana", "ana", "ref-reader"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{first.GetSessionToken(), second.GetSessionToken()} {
		if got := e.whoAmI(t, tok).GetRoles(); !slices.Equal(got, []string{"reader"}) {
			t.Fatalf("after the next sign-in: %v", got)
		}
	}
	// Removed from every role group: the sign-in is refused, creates no session, and the sessions still open lose
	// the roles of the sign-in before.
	sessions := e.count(t, "sessions")
	_, err = e.create(person("sub-ana", "ana", "other-reader", "ref"))
	wantCode(t, err, connect.CodePermissionDenied)
	if !strings.Contains(err.Error(), "no role in this tenant") {
		t.Fatalf("refusal %v does not say why", err)
	}
	if n := e.count(t, "sessions"); n != sessions {
		t.Fatalf("a refused sign-in left %d sessions, want %d", n, sessions)
	}
	for _, tok := range []string{first.GetSessionToken(), second.GetSessionToken()} {
		if got := e.whoAmI(t, tok).GetRoles(); len(got) != 0 {
			t.Fatalf("an open session after the refused sign-in: %v", got)
		}
	}
	if n := e.count(t, "users"); n != 1 {
		t.Fatalf("%d users", n)
	}
}

func TestCreateOIDCSessionNeedsTheInternalToken(t *testing.T) {
	e := newOIDCEnv(t, AuthModeBoth, "")
	ctx := context.Background()
	msg := person("sub-x", "x", "ref-admin")
	_, err := e.client.CreateOIDCSession(ctx, connect.NewRequest(msg))
	wantCode(t, err, connect.CodeUnauthenticated)
	bad := connect.NewRequest(msg)
	bad.Header().Set("Authorization", "Bearer "+strings.Repeat("x", len(internalToken)))
	_, err = e.client.CreateOIDCSession(ctx, bad)
	wantCode(t, err, connect.CodeUnauthenticated)
	// A signed-in user is not the internal caller either.
	signedIn, err := e.create(person("sub-y", "y", "ref-reader"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.client.CreateOIDCSession(ctx, userReq(signedIn.GetSessionToken(), msg))
	wantCode(t, err, connect.CodePermissionDenied)
	if n := e.count(t, "users"); n != 1 {
		t.Fatalf("%d users, want only y", n)
	}
}

func TestCreateOIDCSessionRefusals(t *testing.T) {
	local := newOIDCEnv(t, AuthModeLocal, "")
	_, err := local.create(person("sub-a", "a", "ref-admin"))
	wantCode(t, err, connect.CodeFailedPrecondition)

	e := newOIDCEnv(t, AuthModeOIDC, "")
	other := person("sub-a", "a", "ref-admin")
	other.Issuer = "https://elsewhere.example.test"
	_, err = e.create(other)
	wantCode(t, err, connect.CodePermissionDenied)
	for name, msg := range map[string]*identityv1.CreateOIDCSessionRequest{
		"too many groups":    person("sub-a", "a", slices.Repeat([]string{"ref-admin"}, 257)...),
		"a group too long":   person("sub-a", "a", strings.Repeat("g", 256)),
		"an empty group":     person("sub-a", "a", ""),
		"no subject":         person("", "a", "ref-admin"),
		"a subject too big":  person(strings.Repeat("s", 256), "a", "ref-admin"),
		"a username too big": person("sub-a", strings.Repeat("u", 256), "ref-admin"),
	} {
		if _, err := e.create(msg); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v, want invalid argument", name, err)
		}
	}
	for name, username := range map[string]string{"no username": "", "a space": "a b", "non-ASCII": "zoë"} {
		if _, err := e.create(person("sub-"+name, username, "ref-admin")); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v, want permission denied", name, err)
		}
	}
	if n := e.wrote(t); n != 0 {
		t.Fatalf("refusals wrote %d rows", n)
	}
}

func TestExistingAccountsAdmitOnlyLinkedPeople(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, identity.ExistingAccounts)
	_, err := e.create(person("sub-a", "a", "ref-admin"))
	wantCode(t, err, connect.CodePermissionDenied)
	if n := e.wrote(t); n != 0 {
		t.Fatalf("a refusal wrote %d rows", n)
	}
	if _, err := identity.CreateExternal(context.Background(), e.db, "a", ssoIssuer, "sub-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.create(person("sub-a", "a", "ref-admin")); err != nil {
		t.Fatalf("a linked person: %v", err)
	}
}

func TestDisabledUserIsRefusedWhateverTheGroups(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, "")
	res, err := e.create(person("sub-a", "a", "ref-admin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Writer().Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, res.GetUser().GetId()); err != nil {
		t.Fatal(err)
	}
	before := e.count(t, "sessions")
	_, err = e.create(person("sub-a", "a", "ref-admin"))
	wantCode(t, err, connect.CodePermissionDenied)
	if e.count(t, "sessions") != before || e.count(t, "users") != 1 {
		t.Fatal("a disabled user's sign-in wrote rows")
	}
}

// TestUsernameCollisionAsksToLink: a first sign-in whose username is a local user's creates nothing and asks the
// person to sign in locally and link.
func TestUsernameCollisionAsksToLink(t *testing.T) {
	e := newOIDCEnv(t, AuthModeBoth, "")
	if _, err := local.Create(context.Background(), e.db, "ana", anaPassword, "reader"); err != nil {
		t.Fatal(err)
	}
	before := e.wrote(t)
	_, err := e.create(person("sub-ana", "ANA", "ref-admin"))
	wantCode(t, err, connect.CodeAlreadyExists)
	if e.wrote(t) != before {
		t.Fatal("a refused sign-in wrote rows")
	}
}

func (e *oidcEnv) localSignIn(t *testing.T, username string) string {
	t.Helper()
	res, err := e.client.SignIn(context.Background(), internalReq(&identityv1.SignInRequest{
		Username: username, Password: anaPassword, ClientAddress: "192.0.2.1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.GetSessionToken()
}

// TestLinkAttachesToTheSignedInUserAndReplacesTheSession: the identity goes to the user of the session named,
// never to the username the provider sent; that session ends and a new token is issued.
func TestLinkAttachesToTheSignedInUserAndReplacesTheSession(t *testing.T) {
	e := newOIDCEnv(t, AuthModeBoth, "")
	ctx := context.Background()
	ana, err := local.Create(ctx, e.db, "ana", anaPassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.Create(ctx, e.db, "bo", anaPassword, "reader"); err != nil {
		t.Fatal(err)
	}
	old := e.localSignIn(t, "ana")
	link := person("sub-ana", "bo", "ref-admin", "ref-reader")
	link.LinkSessionToken = old
	res, err := e.create(link)
	if err != nil {
		t.Fatal(err)
	}
	if res.GetSessionToken() == old || res.GetUser().GetId() != ana || !slices.Equal(res.GetUser().GetRoles(), []string{"admin", "reader"}) {
		t.Fatalf("link answered %+v", res)
	}
	_, err = e.client.WhoAmI(ctx, userReq(old, &identityv1.WhoAmIRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated)
	if who := e.whoAmI(t, res.GetSessionToken()); who.GetId() != ana {
		t.Fatalf("the new session is %s's", who.GetUsername())
	}
	// From now on the identity signs ana in.
	again, err := e.create(person("sub-ana", "whatever", "ref-reader"))
	if err != nil || again.GetUser().GetId() != ana {
		t.Fatalf("sign-in after linking: %+v, %v", again, err)
	}
}

func TestLinkRefusals(t *testing.T) {
	e := newOIDCEnv(t, AuthModeBoth, "")
	ctx := context.Background()
	if _, err := local.Create(ctx, e.db, "ana", anaPassword, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Create(ctx, e.db, "bo", anaPassword, "reader"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.create(person("sub-cy", "cy", "ref-reader")); err != nil {
		t.Fatal(err)
	}
	ana := e.localSignIn(t, "ana")
	bo := e.localSignIn(t, "bo")
	linking := func(token, sub string, groups ...string) *identityv1.CreateOIDCSessionRequest {
		m := person(sub, "x", groups...)
		m.LinkSessionToken = token
		return m
	}
	before := e.wrote(t)
	_, err := e.create(linking(strings.Repeat("A", 43), "sub-new", "ref-reader"))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = e.create(linking(bo, "sub-cy", "ref-reader"))
	wantCode(t, err, connect.CodeAlreadyExists)
	_, err = e.create(linking(bo, "sub-bo", "other-reader"))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = e.create(linking(ana, "sub-ana", "ref-reader"))
	wantCode(t, err, connect.CodeFailedPrecondition)
	if e.wrote(t) != before {
		t.Fatal("refused links wrote rows")
	}
	for _, tok := range []string{ana, bo} {
		e.whoAmI(t, tok)
	}
}

// TestChangePasswordRefusedWithoutPasswordSignIn: under oidc no password is used, so none can be changed.
func TestChangePasswordRefusedWithoutPasswordSignIn(t *testing.T) {
	e := newOIDCEnv(t, AuthModeOIDC, "")
	res, err := e.create(person("sub-a", "a", "ref-reader"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.client.ChangePassword(context.Background(), userReq(res.GetSessionToken(), &identityv1.ChangePasswordRequest{
		CurrentPassword: anaPassword, NewPassword: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
}
