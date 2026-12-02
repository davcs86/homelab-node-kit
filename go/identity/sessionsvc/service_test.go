package sessionsvc

import (
	"bytes"
	"context"
	"io"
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

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const (
	internalToken = "0123456789abcdef0123456789abcdef"
	anaPassword   = "ana's test password, long enough"
	benPassword   = "ben's test password, long enough"
	newPassword   = "ana's new test password, also long"
)

// syncBuffer collects log lines written on the server's goroutines.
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

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	db      *store.DB
	client  identityv1connect.SessionServiceClient
	reports refv1connect.ReportServiceClient
	clock   *clock
	logs    *syncBuffer
	ana     string // user id; roles editor and reader
}

// newEnv serves the session service and the reference service behind the kit's real chain, as a generated
// API mounts the session service beside its own.
func newEnv(t *testing.T, authMode string) *env {
	t.Helper()
	ctx := context.Background()
	db, roles := kittest.Open(t)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, clock: &clock{t: time.Now()}, logs: &syncBuffer{}}
	log := slog.New(slog.NewJSONHandler(e.logs, nil))
	svc, err := New(db, local.NewSource(db), sessions, roles, authMode, log)
	if err != nil {
		t.Fatal(err)
	}
	svc.now = e.clock.now
	methods := maps.Clone(refv1.Methods)
	maps.Copy(methods, identityv1.Methods)
	chain := rpc.NewHandler(methods, []rpc.Authenticator{internal, sessions}, acl.NewAuthorizer(db, roles), rpc.WithLogger(log))
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewSessionServiceHandler(svc, chain))
	mux.Handle(refv1connect.NewReportServiceHandler(refsvc.NewServer(), chain))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e.client = identityv1connect.NewSessionServiceClient(srv.Client(), srv.URL)
	e.reports = refv1connect.NewReportServiceClient(srv.Client(), srv.URL)

	if e.ana, err = local.Create(ctx, db, "ana", anaPassword, "reader", "editor"); err != nil {
		t.Fatal(err)
	}
	return e
}

func internalReq[T any](msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", "Bearer "+internalToken)
	return req
}

func userReq[T any](token string, msg *T) *connect.Request[T] {
	req := internalReq(msg)
	req.Header().Set(rpc.SessionHeader, token)
	return req
}

func (e *env) signIn(username, password, address string) (*identityv1.SignInResponse, error) {
	res, err := e.client.SignIn(context.Background(), internalReq(&identityv1.SignInRequest{
		Username: username, Password: password, ClientAddress: address,
	}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (e *env) mustSignIn(t *testing.T, username, password, address string) string {
	t.Helper()
	res, err := e.signIn(username, password, address)
	if err != nil {
		t.Fatalf("sign in %s from %s: %v", username, address, err)
	}
	return res.GetSessionToken()
}

func (e *env) whoAmI(token string) (*identityv1.User, error) {
	res, err := e.client.WhoAmI(context.Background(), userReq(token, &identityv1.WhoAmIRequest{}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetUser(), nil
}

func wantCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Fatalf("got code %v (err %v), want %v", got, err, want)
	}
}

func (e *env) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := e.db.Reader().QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSignInReturnsASessionThatWorks(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	before := time.Now()
	res, err := e.signIn("ana", anaPassword, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	u := res.GetUser()
	if u.GetId() != e.ana || u.GetUsername() != "ana" || !slices.Equal(u.GetRoles(), []string{"editor", "reader"}) {
		t.Fatalf("user %v", u)
	}
	if exp := res.GetExpiresAt().AsTime(); exp.Before(before.Add(time.Hour-time.Second)) || exp.After(time.Now().Add(time.Hour)) {
		t.Fatalf("expires_at %v, want about an hour from now", exp)
	}
	who, err := e.whoAmI(res.GetSessionToken())
	if err != nil {
		t.Fatalf("the new session does not work: %v", err)
	}
	if who.GetId() != e.ana {
		t.Fatalf("whoami %v", who)
	}
	var stored string
	if err := e.db.Reader().QueryRow(`SELECT token_hash FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != session.TokenHash(res.GetSessionToken()) {
		t.Fatal("the session is not stored as the token's hash")
	}
}

func TestWrongPasswordUnknownUserAndDisabledUserLookTheSame(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	ben, err := local.Create(ctx, e.db, "ben", benPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(e.db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, ben, true); err != nil {
		t.Fatal(err)
	}
	attempts := map[string][2]string{
		"wrong password": {"ana", benPassword},
		"unknown user":   {"nobody", anaPassword},
		"disabled user":  {"ben", benPassword},
	}
	var first string
	for name, a := range attempts {
		_, err := e.signIn(a[0], a[1], "192.0.2.1")
		wantCode(t, err, connect.CodeUnauthenticated)
		if first == "" {
			first = err.Error()
		}
		if err.Error() != first {
			t.Errorf("%s: %q differs from %q", name, err.Error(), first)
		}
	}
	if n := e.count(t, "sessions"); n != 0 {
		t.Fatalf("%d sessions created", n)
	}
}

func TestSignInRefusedWithoutTheInternalToken(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	msg := &identityv1.SignInRequest{Username: "ana", Password: anaPassword, ClientAddress: "192.0.2.1"}
	_, err := e.client.SignIn(ctx, connect.NewRequest(msg))
	wantCode(t, err, connect.CodeUnauthenticated)

	wrong := connect.NewRequest(msg)
	wrong.Header().Set("Authorization", "Bearer "+strings.Repeat("x", 32))
	_, err = e.client.SignIn(ctx, wrong)
	wantCode(t, err, connect.CodeUnauthenticated)

	// A signed-in user is not the internal caller either.
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	_, err = e.client.SignIn(ctx, userReq(token, msg))
	wantCode(t, err, connect.CodePermissionDenied)
	if n := e.count(t, "sessions"); n != 1 {
		t.Fatalf("%d sessions, want only the one signed in with the internal token", n)
	}
}

func TestSignInRefusedInOIDCMode(t *testing.T) {
	e := newEnv(t, AuthModeOIDC)
	_, err := e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeFailedPrecondition)
	if n := e.count(t, "sessions"); n != 0 {
		t.Fatalf("%d sessions created", n)
	}
}

func TestNewRefusesAnUnknownAuthMode(t *testing.T) {
	db, roles := kittest.Open(t)
	internal, _ := rpc.InternalTokenAuthenticator(internalToken)
	sessions, _ := session.NewManager(db, internal, time.Hour)
	if _, err := New(db, local.NewSource(db), sessions, roles, "ldap", slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("unknown auth mode accepted")
	}
	if _, err := New(db, local.NewSource(db), sessions, roles, AuthModeBoth, slog.New(slog.NewJSONHandler(io.Discard, nil))); err != nil {
		t.Fatalf("both refused: %v", err)
	}
}

func TestSignInClosedUntilAUserExists(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	if _, err := e.db.Writer().Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	_, err := e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeFailedPrecondition)
}

func TestFailedSignInLeavesNoSession(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	if _, err := e.db.Writer().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	_, err := e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeInternal)
	if n := e.count(t, "sessions"); n != 0 {
		t.Fatalf("%d sessions stored for a sign-in that returned no token", n)
	}
}

func TestSixthFailureIsRateLimited(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	for i := range maxFailures {
		_, err := e.signIn("ana", benPassword, "192.0.2.1")
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("failure %d: %v, want unauthenticated", i+1, err)
		}
	}
	_, err := e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeResourceExhausted)

	e.clock.advance(failureWindow)
	if _, err := e.signIn("ana", anaPassword, "192.0.2.1"); err != nil {
		t.Fatalf("a minute later: %v", err)
	}
}

func TestRateLimitIsPerAddressAndPerUsername(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	if _, err := local.Create(context.Background(), e.db, "ben", benPassword); err != nil {
		t.Fatal(err)
	}
	// One address guessing many usernames.
	for i := range maxFailures {
		_, err := e.signIn("nobody"+string(rune('a'+i)), anaPassword, "192.0.2.1")
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	_, err := e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeResourceExhausted)
	e.mustSignIn(t, "ana", anaPassword, "192.0.2.2")
	_, err = e.signIn("ana", anaPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeResourceExhausted) // a success elsewhere does not reset it

	// Many addresses guessing one username.
	for i := range maxFailures {
		_, err := e.signIn("ben", anaPassword, "198.51.100."+string(rune('1'+i)))
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	_, err = e.signIn("ben", benPassword, "203.0.113.1")
	wantCode(t, err, connect.CodeResourceExhausted)
	e.mustSignIn(t, "ana", anaPassword, "203.0.113.1")
}

// Usernames match without regard to case, so the limit must too.
func TestRateLimitIgnoresUsernameCase(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	for i, name := range []string{"ana", "Ana", "aNa", "anA", "ANa"} {
		_, err := e.signIn(name, benPassword, "198.51.100."+string(rune('1'+i)))
		wantCode(t, err, connect.CodeUnauthenticated)
	}
	_, err := e.signIn("ANA", anaPassword, "203.0.113.1")
	wantCode(t, err, connect.CodeResourceExhausted)
}

func TestSignOutRevokesTheSession(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	if _, err := e.client.SignOut(ctx, internalReq(&identityv1.SignOutRequest{SessionToken: token})); err != nil {
		t.Fatal(err)
	}
	_, err := e.whoAmI(token)
	wantCode(t, err, connect.CodeUnauthenticated)
	for _, unknown := range []string{token, "not-a-token"} {
		if _, err := e.client.SignOut(ctx, internalReq(&identityv1.SignOutRequest{SessionToken: unknown})); err != nil {
			t.Fatalf("unknown token %q: %v", unknown, err)
		}
	}
	other := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	_, err = e.client.SignOut(ctx, connect.NewRequest(&identityv1.SignOutRequest{SessionToken: other}))
	wantCode(t, err, connect.CodeUnauthenticated)
	if _, err := e.whoAmI(other); err != nil {
		t.Fatalf("a refused sign-out revoked the session: %v", err)
	}
}

func TestWhoAmIListsRolesAndPermissions(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	u, err := e.whoAmI(token)
	if err != nil {
		t.Fatal(err)
	}
	if u.GetUsername() != "ana" || !slices.Equal(u.GetRoles(), []string{"editor", "reader"}) ||
		!slices.Equal(u.GetPermissions(), []string{"report:read", "report:write"}) {
		t.Fatalf("whoami %v", u)
	}
	if err := useradmin.New(e.db, acl.RoleSet{}, nil).RevokeRole(context.Background(), useradmin.HostOperator, e.ana, "editor"); err != nil {
		t.Fatal(err)
	}
	if u, err = e.whoAmI(token); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(u.GetRoles(), []string{"reader"}) || !slices.Equal(u.GetPermissions(), []string{"report:read"}) {
		t.Fatalf("after unassigning editor: %v", u)
	}
}

// Review focus: a valid session for a user who lost access is denied on the next call.
func TestSessionLosesAccessOnTheNextCall(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	if _, err := e.whoAmI(token); err != nil {
		t.Fatal(err)
	}
	if err := useradmin.New(e.db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, e.ana, true); err != nil {
		t.Fatal(err)
	}
	_, err := e.whoAmI(token)
	wantCode(t, err, connect.CodeUnauthenticated)

	cara, err := local.Create(ctx, e.db, "cara", benPassword, "editor")
	if err != nil {
		t.Fatal(err)
	}
	token = e.mustSignIn(t, "cara", benPassword, "192.0.2.2")
	update := func() error {
		_, err := e.reports.UpdateReport(ctx, userReq(token, &refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}))
		return err
	}
	if err := update(); err != nil {
		t.Fatalf("editor refused: %v", err)
	}
	if err := useradmin.New(e.db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, cara, "editor"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, update(), connect.CodePermissionDenied)
}

func TestWhoAmIRefusesAnonymousAndService(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	_, err := e.client.WhoAmI(context.Background(), connect.NewRequest(&identityv1.WhoAmIRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = e.client.WhoAmI(context.Background(), internalReq(&identityv1.WhoAmIRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestChangePasswordRevokesOtherSessionsAndTokens(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	mine := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	other := e.mustSignIn(t, "ana", anaPassword, "192.0.2.2")
	tokens := session.NewTokens(e.db)
	pat, _, err := tokens.Create(ctx, e.ana, "laptop", []string{"reports.read"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	change := func(current, next string) error {
		_, err := e.client.ChangePassword(ctx, userReq(mine, &identityv1.ChangePasswordRequest{CurrentPassword: current, NewPassword: next}))
		return err
	}
	wantCode(t, change(benPassword, newPassword), connect.CodeInvalidArgument)
	wantCode(t, change(anaPassword, "too short"), connect.CodeInvalidArgument)
	if _, err := e.whoAmI(other); err != nil {
		t.Fatalf("a refused change revoked another session: %v", err)
	}

	if err := change(anaPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := e.whoAmI(mine); err != nil {
		t.Fatalf("the calling session was revoked: %v", err)
	}
	_, err = e.whoAmI(other)
	wantCode(t, err, connect.CodeUnauthenticated)
	if _, err := tokens.Resolve(ctx, pat); err == nil {
		t.Fatal("the access token survived")
	}
	_, err = e.signIn("ana", anaPassword, "192.0.2.3")
	wantCode(t, err, connect.CodeUnauthenticated)
	e.mustSignIn(t, "ana", newPassword, "192.0.2.3")

	_, err = e.client.ChangePassword(ctx, internalReq(&identityv1.ChangePasswordRequest{CurrentPassword: newPassword, NewPassword: anaPassword}))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestWrongCurrentPasswordsAreRateLimited(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	change := func(current string) error {
		_, err := e.client.ChangePassword(context.Background(), userReq(token, &identityv1.ChangePasswordRequest{CurrentPassword: current, NewPassword: newPassword}))
		return err
	}
	for range maxFailures {
		wantCode(t, change(benPassword), connect.CodeInvalidArgument)
	}
	wantCode(t, change(anaPassword), connect.CodeResourceExhausted)
}

func TestNoSecretInLogs(t *testing.T) {
	e := newEnv(t, AuthModeLocal)
	ctx := context.Background()
	_, _ = e.signIn("ana", benPassword, "192.0.2.1")
	token := e.mustSignIn(t, "ana", anaPassword, "192.0.2.1")
	if _, err := e.whoAmI(token); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.ChangePassword(ctx, userReq(token, &identityv1.ChangePasswordRequest{CurrentPassword: anaPassword, NewPassword: newPassword})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.client.SignOut(ctx, internalReq(&identityv1.SignOutRequest{SessionToken: token})); err != nil {
		t.Fatal(err)
	}
	// A store failure makes the service log a cause.
	if _, err := e.db.Writer().Exec(`DROP TABLE sessions`); err != nil {
		t.Fatal(err)
	}
	_, err := e.signIn("ana", newPassword, "192.0.2.1")
	wantCode(t, err, connect.CodeInternal)

	logged := e.logs.String()
	noTable := map[string]string{"sqlite": "no such table", "postgres": `relation \"sessions\" does not exist`}[e.db.Dialect()]
	if strings.Count(logged, `"msg":"rpc"`) < 6 || !strings.Contains(logged, noTable) {
		t.Fatalf("the log misses calls or the store error:\n%s", logged)
	}
	for _, secret := range []string{anaPassword, benPassword, newPassword, token, session.TokenHash(token), internalToken} {
		if strings.Contains(logged, secret) {
			t.Fatalf("the log carries a secret %q:\n%s", secret, logged)
		}
	}
}

func TestLimiterForgetsTheOldestKeyPastItsBound(t *testing.T) {
	l := newLimiter(3)
	now := time.Now()
	for _, k := range []string{"a", "b", "c", "d"} {
		for range maxFailures {
			l.acquire(now, k)
		}
	}
	if len(l.keys) != 3 || l.keys["a"] != nil {
		t.Fatalf("tracked %d keys, want 3 without the oldest", len(l.keys))
	}
	if a, _ := l.acquire(now, "a"); !a {
		t.Fatal("the forgotten key is limited")
	}
	if d, _ := l.acquire(now, "d"); d {
		t.Fatal("a tracked key is not limited")
	}
}

func TestLimiterIsSafeForConcurrentUse(t *testing.T) {
	l := newLimiter(maxTrackedKeys)
	now := time.Now()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := string(rune('a' + i%4))
			if ok, _ := l.acquire(now, key, "shared"); ok {
				l.release(now, key, "shared")
			}
		}()
	}
	wg.Wait()
	if n := len(l.keys); n != 0 {
		t.Fatalf("%d keys left after every attempt was released", n)
	}
}
