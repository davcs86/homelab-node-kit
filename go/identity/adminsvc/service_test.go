package adminsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/admincli"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/identity/sessionsvc"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const internalToken = "0123456789abcdef0123456789abcdef"

// accessTokenHeader stands in for the bearer access-token authenticator a tenant may add.
const accessTokenHeader = "X-Test-Access-Token"

var (
	adminPassword  = strings.Repeat("admin-test-pw-", 2)
	readerPassword = strings.Repeat("reader-test-pw-", 2)
	newPassword    = strings.Repeat("reset-test-pw-", 2)
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type tokenAuth struct{ tokens *session.Tokens }

func (a tokenAuth) Authenticate(ctx context.Context, h http.Header) (principal.Principal, bool, error) {
	v := h.Get(accessTokenHeader)
	if v == "" {
		return principal.Principal{}, false, nil
	}
	p, err := a.tokens.Resolve(ctx, v)
	return p, err == nil, err
}

type env struct {
	db       *store.DB
	roles    acl.RoleSet
	svc      *Service
	admin    identityv1connect.AdminServiceClient
	tokens   identityv1connect.AccessTokenServiceClient
	sessions identityv1connect.SessionServiceClient
	logs     *syncBuffer
	ana, ben string // ana: admin; ben: reader
	anaTok   string // ana's session
	benTok   string // ben's session
}

// caller is how a request authenticates.
type caller func(http.Header)

func anonymous(http.Header) {}

func service(h http.Header) { h.Set("Authorization", "Bearer "+internalToken) }

func sessionOf(token string) caller {
	return func(h http.Header) { service(h); h.Set(rpc.SessionHeader, token) }
}

func accessTokenOf(token string) caller {
	return func(h http.Header) { h.Set(accessTokenHeader, token) }
}

func req[T any](who caller, msg *T) *connect.Request[T] {
	r := connect.NewRequest(msg)
	who(r.Header())
	return r
}

// newEnv serves the admin, token and session services behind the kit's chain, as a generated API does.
func newEnv(t *testing.T, authMode string, opts ...Option) *env {
	t.Helper()
	ctx := context.Background()
	db, roles := kittest.OpenWith(t, kittest.AdminRolesYAML)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, roles: roles, logs: &syncBuffer{}}
	log := slog.New(slog.NewJSONHandler(e.logs, nil))
	if e.svc, err = New(db, roles, authMode, log, opts...); err != nil {
		t.Fatal(err)
	}
	signIn, err := sessionsvc.New(db, local.NewSource(db), sessions, roles, sessionsvc.AuthModeLocal, log)
	if err != nil {
		t.Fatal(err)
	}
	chain := rpc.NewHandler(maps.Clone(identityv1.Methods),
		[]rpc.Authenticator{internal, sessions, tokenAuth{session.NewTokens(db)}}, acl.NewAuthorizer(db, roles), rpc.WithLogger(log))
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewAdminServiceHandler(e.svc, chain))
	mux.Handle(identityv1connect.NewAccessTokenServiceHandler(e.svc, chain))
	mux.Handle(identityv1connect.NewSessionServiceHandler(signIn, chain))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e.admin = identityv1connect.NewAdminServiceClient(srv.Client(), srv.URL)
	e.tokens = identityv1connect.NewAccessTokenServiceClient(srv.Client(), srv.URL)
	e.sessions = identityv1connect.NewSessionServiceClient(srv.Client(), srv.URL)

	if e.ana, err = local.Create(ctx, db, "ana", adminPassword, "admin"); err != nil {
		t.Fatal(err)
	}
	if e.ben, err = local.Create(ctx, db, "ben", readerPassword, "reader"); err != nil {
		t.Fatal(err)
	}
	e.anaTok = e.signIn(t, "ana", adminPassword)
	e.benTok = e.signIn(t, "ben", readerPassword)
	return e
}

func (e *env) signIn(t *testing.T, username, password string) string {
	t.Helper()
	res, err := e.sessions.SignIn(context.Background(), req(service, &identityv1.SignInRequest{
		Username: username, Password: password, ClientAddress: "192.0.2.1",
	}))
	if err != nil {
		t.Fatalf("sign in %s: %v", username, err)
	}
	return res.Msg.GetSessionToken()
}

func (e *env) whoAmI(token string) error {
	_, err := e.sessions.WhoAmI(context.Background(), req(sessionOf(token), &identityv1.WhoAmIRequest{}))
	return err
}

func (e *env) disabled(t *testing.T, id string) bool {
	t.Helper()
	u, err := useradmin.New(e.db, acl.RoleSet{}, nil).Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u.Disabled
}

func wantCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Fatalf("got code %v (err %v), want %v", got, err, want)
	}
}

func ttl(d time.Duration) *durationpb.Duration { return durationpb.New(d) }

// call is one RPC, made as who; target is a user id it acts on.
type call struct {
	name     string
	mutation bool
	manage   bool // needs nodekit_users:manage; else nodekit_users:read, or none for token methods
	token    bool // an AccessTokenService method
	do       func(e *env, who caller, target string) error
}

var calls = []call{
	{name: "ListUsers", do: func(e *env, who caller, _ string) error {
		_, err := e.admin.ListUsers(context.Background(), req(who, &identityv1.ListUsersRequest{Limit: 10}))
		return err
	}},
	{name: "ListRoles", do: func(e *env, who caller, _ string) error {
		_, err := e.admin.ListRoles(context.Background(), req(who, &identityv1.ListRolesRequest{}))
		return err
	}},
	{name: "CreateUser", mutation: true, manage: true, do: func(e *env, who caller, _ string) error {
		_, err := e.admin.CreateUser(context.Background(), req(who, &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
		return err
	}},
	{name: "SetUserDisabled", mutation: true, manage: true, do: func(e *env, who caller, target string) error {
		_, err := e.admin.SetUserDisabled(context.Background(), req(who, &identityv1.SetUserDisabledRequest{UserId: target}))
		return err
	}},
	{name: "ResetPassword", mutation: true, manage: true, do: func(e *env, who caller, target string) error {
		_, err := e.admin.ResetPassword(context.Background(), req(who, &identityv1.ResetPasswordRequest{UserId: target, Password: newPassword}))
		return err
	}},
	{name: "AssignRole", mutation: true, manage: true, do: func(e *env, who caller, target string) error {
		_, err := e.admin.AssignRole(context.Background(), req(who, &identityv1.AssignRoleRequest{UserId: target, Role: "editor"}))
		return err
	}},
	{name: "RevokeRole", mutation: true, manage: true, do: func(e *env, who caller, target string) error {
		_, err := e.admin.RevokeRole(context.Background(), req(who, &identityv1.RevokeRoleRequest{UserId: target, Role: "reader"}))
		return err
	}},
	{name: "ListTokens", token: true, do: func(e *env, who caller, _ string) error {
		_, err := e.tokens.ListTokens(context.Background(), req(who, &identityv1.ListTokensRequest{}))
		return err
	}},
	{name: "CreateToken", mutation: true, token: true, do: func(e *env, who caller, _ string) error {
		_, err := e.tokens.CreateToken(context.Background(), req(who, &identityv1.CreateTokenRequest{
			Name: "ci", Scopes: []string{"reports.read"}, Ttl: ttl(time.Hour)}))
		return err
	}},
	{name: "RevokeToken", mutation: true, token: true, do: func(e *env, who caller, _ string) error {
		_, err := e.tokens.RevokeToken(context.Background(), req(who, &identityv1.RevokeTokenRequest{Id: "no-such-token"}))
		return err
	}},
}

func TestEachMethodIsAllowedWithItsPermissionAndRefusedWithout(t *testing.T) {
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, sessionsvc.AuthModeLocal)
			target := e.ben
			if c.name == "SetUserDisabled" || c.name == "ResetPassword" {
				// Acting on a third user keeps both sessions valid for the second call.
				cara, err := local.Create(context.Background(), e.db, "dora", readerPassword, "reader")
				if err != nil {
					t.Fatal(err)
				}
				target = cara
			}
			err := c.do(e, sessionOf(e.anaTok), target)
			if c.name == "RevokeToken" {
				wantCode(t, err, connect.CodeNotFound) // admitted; the id is unknown
			} else if err != nil {
				t.Fatalf("the administrator was refused: %v", err)
			}
			err = c.do(e, sessionOf(e.benTok), target)
			switch {
			case c.token && c.name == "RevokeToken":
				wantCode(t, err, connect.CodeNotFound)
			case c.token:
				if err != nil {
					t.Fatalf("a signed-in reader was refused a token method: %v", err)
				}
			default:
				wantCode(t, err, connect.CodePermissionDenied)
			}
		})
	}
}

// Review focus: only a session principal may change anything; a service or an access token never may.
func TestMutationsRefuseAnonymousServiceAndAccessTokenCallers(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	// ana's token carries every permission she holds; ben's carries reports.read.
	anaPAT, _, err := session.NewTokens(e.db).Create(context.Background(), e.ana, "all", []string{"users.manage", "reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	benPAT, _, err := session.NewTokens(e.db).Create(context.Background(), e.ben, "r", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		if !c.mutation {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			wantCode(t, c.do(e, anonymous, e.ben), connect.CodeUnauthenticated)
			wantCode(t, c.do(e, service, e.ben), connect.CodePermissionDenied)
			pat := anaPAT
			if c.token {
				pat = benPAT
			}
			wantCode(t, c.do(e, accessTokenOf(pat), e.ben), connect.CodePermissionDenied)
		})
	}
	if e.disabled(t, e.ben) {
		t.Fatal("a refused call disabled ben")
	}
	// Reads stay open to an access token whose scope covers them.
	if _, err := e.admin.ListUsers(context.Background(), req(accessTokenOf(anaPAT), &identityv1.ListUsersRequest{Limit: 10})); err != nil {
		t.Fatalf("ListUsers with a users.manage token: %v", err)
	}
}

func TestDisableRevokesSessionsAndTokens(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	pat, _, err := session.NewTokens(e.db).Create(ctx, e.ben, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.whoAmI(e.benTok); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.SetUserDisabled(ctx, req(sessionOf(e.anaTok), &identityv1.SetUserDisabledRequest{UserId: e.ben, Disabled: true})); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.whoAmI(e.benTok), connect.CodeUnauthenticated)
	if _, err := session.NewTokens(e.db).Resolve(ctx, pat); err == nil {
		t.Fatal("ben's access token survived the disable")
	}
	if _, err := e.admin.SetUserDisabled(ctx, req(sessionOf(e.anaTok), &identityv1.SetUserDisabledRequest{UserId: e.ben})); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.whoAmI(e.benTok), connect.CodeUnauthenticated)
	e.signIn(t, "ben", readerPassword)
}

func TestResetPasswordRevokesSessions(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	if _, err := e.admin.ResetPassword(context.Background(), req(sessionOf(e.anaTok), &identityv1.ResetPasswordRequest{UserId: e.ben, Password: newPassword})); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.whoAmI(e.benTok), connect.CodeUnauthenticated)
	e.signIn(t, "ben", newPassword)
}

func lastManager(t *testing.T, err error) {
	t.Helper()
	wantCode(t, err, connect.CodeFailedPrecondition)
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("not a connect error: %v", err)
	}
	for _, d := range ce.Details() {
		if v, derr := d.Value(); derr == nil {
			if r, ok := v.(*identityv1.AdminRefusal); ok && r.GetReason() == identityv1.AdminRefusal_REASON_LAST_MANAGER {
				return
			}
		}
	}
	t.Fatalf("no last-manager refusal detail on %v", err)
}

// Review focus: the last administrator can neither be disabled nor lose the role.
func TestLastAdministratorIsKept(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	as := sessionOf(e.anaTok)
	disable := func(id string) error {
		_, err := e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: id, Disabled: true}))
		return err
	}
	revoke := func(id string) error {
		_, err := e.admin.RevokeRole(ctx, req(as, &identityv1.RevokeRoleRequest{UserId: id, Role: "admin"}))
		return err
	}
	lastManager(t, disable(e.ana))
	lastManager(t, revoke(e.ana))
	if u, err := useradmin.New(e.db, acl.RoleSet{}, nil).Get(ctx, e.ana); err != nil || u.Disabled || !slices.Equal(u.Roles, []string{"admin"}) {
		t.Fatalf("a refused change changed ana: %+v, %v", u, err)
	}

	if _, err := e.admin.AssignRole(ctx, req(as, &identityv1.AssignRoleRequest{UserId: e.ben, Role: "admin"})); err != nil {
		t.Fatal(err)
	}
	if err := revoke(e.ana); err != nil {
		t.Fatalf("revoke with a second administrator: %v", err)
	}
	// ana's session lost the permission with the role; ben, now the only administrator, cannot leave.
	wantCode(t, disable(e.ben), connect.CodePermissionDenied)
	_, err := e.admin.SetUserDisabled(ctx, req(sessionOf(e.benTok), &identityv1.SetUserDisabledRequest{UserId: e.ben, Disabled: true}))
	lastManager(t, err)
	if _, err := e.admin.AssignRole(ctx, req(sessionOf(e.benTok), &identityv1.AssignRoleRequest{UserId: e.ana, Role: "admin"})); err != nil {
		t.Fatal(err)
	}
	if err := disable(e.ben); err != nil {
		t.Fatalf("disable with a second administrator: %v", err)
	}
}

// The CLI and the API refuse the same lock-out with the same code.
func TestCLIAndAPIRefuseTheLastAdministratorAlike(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	var out, errOut bytes.Buffer
	cliErr := admincli.Run(context.Background(), admincli.Env{DB: e.db, Roles: e.roles, Stdout: &out, Stderr: &errOut}, []string{"disable", "ana"})
	if !errors.Is(cliErr, useradmin.ErrLastManager) {
		t.Fatalf("CLI disable of the last administrator: %v", cliErr)
	}
	_, apiErr := e.admin.SetUserDisabled(context.Background(), req(sessionOf(e.anaTok), &identityv1.SetUserDisabledRequest{UserId: e.ana, Disabled: true}))
	lastManager(t, apiErr)
	lastManager(t, e.svc.fail(context.Background(), "", cliErr))
	if e.disabled(t, e.ana) {
		t.Fatal("ana was disabled")
	}
}

func TestCreateTokenRefusesAScopeTheCallerLacks(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	create := func(token string, scopes ...string) (*identityv1.CreateTokenResponse, error) {
		res, err := e.tokens.CreateToken(ctx, req(sessionOf(token), &identityv1.CreateTokenRequest{Name: "ci", Scopes: scopes, Ttl: ttl(time.Hour)}))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	_, err := create(e.benTok, "reports.read", "users.read")
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = create(e.benTok, "nope")
	wantCode(t, err, connect.CodeInvalidArgument)

	list, err := e.tokens.ListTokens(ctx, req(sessionOf(e.benTok), &identityv1.ListTokensRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := list.Msg.GetGrantableScopes(); !slices.Equal(got, []string{"reports.read"}) {
		t.Fatalf("ben may grant %v, want [reports.read]", got)
	}

	res, err := create(e.benTok, "reports.read")
	if err != nil {
		t.Fatal(err)
	}
	at := res.GetAccessToken()
	if res.GetToken() == "" || at.GetId() == "" || at.GetName() != "ci" || !slices.Equal(at.GetScopes(), []string{"reports.read"}) ||
		at.GetCreatedAt() == nil || at.GetExpiresAt().AsTime().Sub(at.GetCreatedAt().AsTime()) != time.Hour {
		t.Fatalf("CreateToken = %v", res)
	}
	p, err := session.NewTokens(e.db).Resolve(ctx, res.GetToken())
	if err != nil || p.UserID != e.ben {
		t.Fatalf("the new token resolves to %+v, %v", p, err)
	}
	list, err = e.tokens.ListTokens(ctx, req(sessionOf(e.benTok), &identityv1.ListTokensRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Msg.GetTokens()) != 1 || list.Msg.GetTokens()[0].GetId() != at.GetId() || strings.Contains(list.Msg.String(), res.GetToken()) {
		t.Fatalf("ListTokens = %v", list.Msg)
	}
	if others, err := e.tokens.ListTokens(ctx, req(sessionOf(e.anaTok), &identityv1.ListTokensRequest{})); err != nil || len(others.Msg.GetTokens()) != 0 {
		t.Fatalf("ana sees %v, %v", others, err)
	}
}

func TestRevokingAnotherUsersTokenLooksLikeAnUnknownID(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	pat, id, err := session.NewTokens(e.db).Create(ctx, e.ben, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(token, id string) error {
		_, err := e.tokens.RevokeToken(ctx, req(sessionOf(token), &identityv1.RevokeTokenRequest{Id: id}))
		return err
	}
	others, unknown := revoke(e.anaTok, id), revoke(e.anaTok, "0123456789abcdef0123456789abcdef")
	wantCode(t, others, connect.CodeNotFound)
	if others.Error() != unknown.Error() {
		t.Fatalf("another user's id answers %q, an unknown id %q", others, unknown)
	}
	if _, err := session.NewTokens(e.db).Resolve(ctx, pat); err != nil {
		t.Fatalf("ana revoked ben's token: %v", err)
	}
	if err := revoke(e.benTok, id); err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewTokens(e.db).Resolve(ctx, pat); err == nil {
		t.Fatal("the revoked token still resolves")
	}
}

func TestOtherIdentitySources(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	const issuer = "https://sso.example.test"
	if _, err := e.db.Writer().ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, 's1')`, e.ben, issuer); err != nil {
		t.Fatal(err)
	}
	as := sessionOf(e.anaTok)
	// ben keeps his local identity beside the directory one: his local password can still be reset.
	if _, err := e.admin.ResetPassword(ctx, req(as, &identityv1.ResetPasswordRequest{UserId: e.ben, Password: newPassword})); err != nil {
		t.Fatalf("reset for a local user with a directory identity: %v", err)
	}
	e.signIn(t, "ben", newPassword)
	cara, err := identity.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Writer().ExecContext(ctx, `INSERT INTO users (id, username, created_at) VALUES ($1, 'cara', 0)`, cara); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Writer().ExecContext(ctx, `INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, 's2')`, cara, issuer); err != nil {
		t.Fatal(err)
	}
	_, err = e.admin.ResetPassword(ctx, req(as, &identityv1.ResetPasswordRequest{UserId: cara, Password: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	if !strings.Contains(err.Error(), issuer) {
		t.Fatalf("the refusal %q does not name the source", err)
	}
	list, err := e.admin.ListUsers(ctx, req(as, &identityv1.ListUsersRequest{Limit: 10}))
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	for _, u := range list.Msg.GetUsers() {
		sources = append(sources, u.GetUsername()+"="+u.GetSource())
	}
	if !slices.Equal(sources, []string{"ana=local", "ben=" + issuer, "cara=" + issuer}) {
		t.Fatalf("sources %v", sources)
	}
	if _, err := e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: e.ben, Disabled: true})); err != nil {
		t.Fatalf("disable a directory user: %v", err)
	}
	if _, err := e.admin.ListRoles(ctx, req(as, &identityv1.ListRolesRequest{})); err != nil {
		t.Fatal(err)
	}

	oidc := newEnv(t, sessionsvc.AuthModeOIDC)
	_, err = oidc.admin.CreateUser(ctx, req(sessionOf(oidc.anaTok), &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	if !strings.Contains(err.Error(), "oidc") {
		t.Fatalf("the refusal %q does not name the source", err)
	}
	_, err = oidc.admin.ResetPassword(ctx, req(sessionOf(oidc.anaTok), &identityv1.ResetPasswordRequest{UserId: oidc.ben, Password: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
}

func TestListUsersAndRoles(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	as := sessionOf(e.anaTok)
	res, err := e.admin.CreateUser(ctx, req(as, &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
	if err != nil {
		t.Fatal(err)
	}
	if u := res.Msg.GetUser(); u.GetUsername() != "cara" || len(u.GetRoles()) != 0 || u.GetDisabled() || u.GetSource() != "local" {
		t.Fatalf("created %v; want no role unless given", u)
	}
	_, err = e.admin.CreateUser(ctx, req(as, &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
	wantCode(t, err, connect.CodeAlreadyExists)
	_, err = e.admin.CreateUser(ctx, req(as, &identityv1.CreateUserRequest{Username: "dora", Password: newPassword, Roles: []string{"nope"}}))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = e.admin.AssignRole(ctx, req(as, &identityv1.AssignRoleRequest{UserId: e.ben, Role: "nope"}))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = e.admin.RevokeRole(ctx, req(as, &identityv1.RevokeRoleRequest{UserId: e.ben, Role: "nope"}))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: "nobody", Disabled: true}))
	wantCode(t, err, connect.CodeNotFound)

	list, err := e.admin.ListUsers(ctx, req(as, &identityv1.ListUsersRequest{Limit: 2}))
	if err != nil {
		t.Fatal(err)
	}
	if got := list.Msg.GetUsers(); len(got) != 2 || got[0].GetUsername() != "ana" || got[1].GetUsername() != "ben" ||
		!slices.Equal(got[0].GetRoles(), []string{"admin"}) {
		t.Fatalf("ListUsers(limit 2) = %v", got)
	}
	roles, err := e.admin.ListRoles(ctx, req(as, &identityv1.ListRolesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range roles.Msg.GetRoles() {
		names = append(names, r.GetName())
	}
	if !slices.Equal(names, []string{"admin", "editor", "reader"}) ||
		!slices.Equal(roles.Msg.GetRoles()[0].GetPermissions(), []string{"nodekit_users:manage", "nodekit_users:read", "report:read"}) {
		t.Fatalf("ListRoles = %v", roles.Msg)
	}
	_, err = e.admin.ListUsers(ctx, req(as, &identityv1.ListUsersRequest{Limit: 101}))
	wantCode(t, err, connect.CodeInvalidArgument)
}

type auditLine struct {
	Msg     string `json:"msg"`
	Kind    string `json:"actor_kind"`
	Actor   string `json:"actor_id"`
	Action  string `json:"action"`
	Target  string `json:"target_id"`
	Outcome string `json:"outcome"`
}

func (e *env) audits(t *testing.T) []auditLine {
	t.Helper()
	var out []auditLine
	for _, line := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		var a auditLine
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if a.Msg == "audit" {
			out = append(out, a)
		}
	}
	return out
}

// Every mutation writes one audit line, and no log line carries a password or a token.
func TestAuditLinesAndNoSecretsInLogs(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	as := sessionOf(e.anaTok)
	before := len(e.audits(t))
	created, err := e.admin.CreateUser(ctx, req(as, &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
	if err != nil {
		t.Fatal(err)
	}
	cara := created.Msg.GetUser().GetId()
	steps := []struct {
		do      func() error
		action  string
		target  string
		outcome string
	}{
		{func() error {
			_, err := e.admin.AssignRole(ctx, req(as, &identityv1.AssignRoleRequest{UserId: cara, Role: "reader"}))
			return err
		}, "AssignRole", cara, "ok"},
		{func() error {
			_, err := e.admin.RevokeRole(ctx, req(as, &identityv1.RevokeRoleRequest{UserId: cara, Role: "reader"}))
			return err
		}, "RevokeRole", cara, "ok"},
		{func() error {
			_, err := e.admin.ResetPassword(ctx, req(as, &identityv1.ResetPasswordRequest{UserId: cara, Password: readerPassword + "-new"}))
			return err
		}, "ResetPassword", cara, "ok"},
		{func() error {
			_, err := e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: cara, Disabled: true}))
			return err
		}, "SetUserDisabled", cara, "ok"},
		{func() error {
			_, err := e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: e.ana, Disabled: true}))
			return err
		}, "SetUserDisabled", e.ana, "last_manager"},
		{func() error {
			_, err := e.admin.ResetPassword(ctx, req(as, &identityv1.ResetPasswordRequest{UserId: cara, Password: "short"}))
			return err
		}, "ResetPassword", cara, "invalid"},
	}
	for _, s := range steps {
		_ = s.do()
	}
	tok, err := e.tokens.CreateToken(ctx, req(as, &identityv1.CreateTokenRequest{Name: "ci", Scopes: []string{"users.read"}, Ttl: ttl(time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	tokID := tok.Msg.GetAccessToken().GetId()
	// An access token never mints another.
	_, err = e.tokens.CreateToken(ctx, req(accessTokenOf(tok.Msg.GetToken()), &identityv1.CreateTokenRequest{Name: "x", Scopes: []string{"users.read"}, Ttl: ttl(time.Hour)}))
	wantCode(t, err, connect.CodePermissionDenied)
	if _, err := e.tokens.RevokeToken(ctx, req(as, &identityv1.RevokeTokenRequest{Id: tokID})); err != nil {
		t.Fatal(err)
	}

	want := []auditLine{{Msg: "audit", Kind: "user", Actor: e.ana, Action: "CreateUser", Target: cara, Outcome: "ok"}}
	for _, s := range steps {
		want = append(want, auditLine{Msg: "audit", Kind: "user", Actor: e.ana, Action: s.action, Target: s.target, Outcome: s.outcome})
	}
	want = append(want,
		auditLine{Msg: "audit", Kind: "user", Actor: e.ana, Action: "CreateToken", Target: tokID, Outcome: "ok"},
		auditLine{Msg: "audit", Kind: "user", Actor: e.ana, Action: "CreateToken", Target: "", Outcome: "denied"},
		auditLine{Msg: "audit", Kind: "user", Actor: e.ana, Action: "RevokeToken", Target: tokID, Outcome: "ok"})
	if got := e.audits(t)[before:]; !slices.Equal(got, want) {
		t.Fatalf("audit lines\n got %+v\nwant %+v", got, want)
	}

	logs := e.logs.String()
	for name, secret := range map[string]string{
		"new password": newPassword, "reset password": readerPassword + "-new", "admin password": adminPassword,
		"access token": tok.Msg.GetToken(), "session token": e.anaTok,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log carries the %s", name)
		}
	}
}

// An access token cannot even list its owner's tokens: every token method needs a session.
func TestListTokensNeedsASession(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	pat, _, err := session.NewTokens(e.db).Create(context.Background(), e.ben, "r", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.tokens.ListTokens(context.Background(), req(accessTokenOf(pat), &identityv1.ListTokensRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
}

// A scope with no permissions grants nothing: it is neither offered nor accepted.
func TestAnEmptyScopeIsNotGrantable(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal)
	ctx := context.Background()
	list, err := e.tokens.ListTokens(ctx, req(sessionOf(e.anaTok), &identityv1.ListTokensRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(list.Msg.GetGrantableScopes(), "empty") {
		t.Fatalf("grantable scopes %v include the empty scope", list.Msg.GetGrantableScopes())
	}
	_, err = e.tokens.CreateToken(ctx, req(sessionOf(e.anaTok), &identityv1.CreateTokenRequest{Name: "e", Scopes: []string{"empty"}, Ttl: ttl(time.Hour)}))
	wantCode(t, err, connect.CodePermissionDenied)
}

// TestWithoutLocalSource: a tenant whose people all come from the directory has no local passwords to create or
// reset, and its lock-out guard counts only directory users.
func TestWithoutLocalSource(t *testing.T) {
	e := newEnv(t, sessionsvc.AuthModeLocal, WithoutLocalSource())
	ctx := context.Background()
	as := sessionOf(e.anaTok)
	_, err := e.admin.CreateUser(ctx, req(as, &identityv1.CreateUserRequest{Username: "cara", Password: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	if !strings.Contains(err.Error(), "directory") {
		t.Fatalf("the refusal %q does not name the directory", err)
	}
	_, err = e.admin.ResetPassword(ctx, req(as, &identityv1.ResetPasswordRequest{UserId: e.ben, Password: newPassword}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	dora, err := useradmin.New(e.db, e.roles, nil).Admit(ctx, identity.Result{Issuer: "ldap", Subject: "uuid-dora", Username: "dora",
		Groups: []string{"ref-admin"}}, "ref-", identity.ProvisionAccounts, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.admin.SetUserDisabled(ctx, req(as, &identityv1.SetUserDisabledRequest{UserId: dora.ID, Disabled: true}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	if !strings.Contains(err.Error(), "manage users") {
		t.Fatalf("err %v, want the lock-out refusal: ana's assigned role counts for nothing here", err)
	}
}
