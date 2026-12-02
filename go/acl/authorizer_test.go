package acl_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const internalToken = "0123456789abcdef0123456789abcdef"

var password = strings.Repeat("s", 20)

// stack is the reference service over real HTTP, behind the chain with the kit's authenticators and authorizer.
type stack struct {
	db     *store.DB
	rs     acl.RoleSet
	authz  acl.Authorizer
	mgr    *session.Manager
	client refv1connect.ReportServiceClient
}

func newStack(t *testing.T) *stack {
	t.Helper()
	db, rs := kittest.Open(t)
	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := session.NewManager(db, internal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authz := acl.NewAuthorizer(db, rs)
	opt := rpc.NewHandler(refv1.Methods, []rpc.Authenticator{internal, mgr}, authz,
		rpc.WithLogger(slog.New(slog.NewJSONHandler(io.Discard, nil))))
	mux := http.NewServeMux()
	mux.Handle(refv1connect.NewReportServiceHandler(refsvc.NewServer(), opt))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return &stack{db: db, rs: rs, authz: authz, mgr: mgr, client: refv1connect.NewReportServiceClient(ts.Client(), ts.URL)}
}

// user creates a local user holding roles and returns its id.
func (s *stack) user(t *testing.T, username string, roles ...string) string {
	t.Helper()
	id, err := local.Create(context.Background(), s.db, username, password)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if err := acl.Assign(context.Background(), s.db, id, r); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// login signs username in with its password and returns the session token.
func (s *stack) login(t *testing.T, username string) string {
	t.Helper()
	ctx := context.Background()
	res, err := local.NewSource(s.db).Authenticate(ctx, username, password)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.FindUser(ctx, s.db, res)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.mgr.Create(ctx, id, res.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func req[T any](msg *T, sessionToken string) *connect.Request[T] {
	r := connect.NewRequest(msg)
	r.Header().Set("Authorization", "Bearer "+internalToken)
	if sessionToken != "" {
		r.Header().Set("X-Session-Token", sessionToken)
	}
	return r
}

func (s *stack) update(tok, id string) error {
	_, err := s.client.UpdateReport(context.Background(), req(&refv1.UpdateReportRequest{ReportId: id, Title: "t"}, tok))
	return err
}

func (s *stack) list(t *testing.T, tok string) ([]string, error) {
	t.Helper()
	res, err := s.client.ListReports(context.Background(), req(&refv1.ListReportsRequest{Limit: 10}, tok))
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, r := range res.Msg.GetReports() {
		ids = append(ids, r.GetId())
	}
	return ids, nil
}

func wantCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Fatalf("got code %v (err %v), want %v", got, err, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRoleChangeAppliesOnNextCall(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana", "editor")
	tok := s.login(t, "ana")
	ok(t, s.update(tok, "r1"))

	ok(t, useradmin.New(s.db, acl.RoleSet{}, nil).RevokeRole(ctx, useradmin.HostOperator, id, "editor"))
	wantCode(t, s.update(tok, "r1"), connect.CodePermissionDenied)

	// A roles.yaml change that takes report:read from reader denies the reader's next list.
	s.user(t, "ben", "reader")
	ben := s.login(t, "ben")
	_, err := s.list(t, ben)
	ok(t, err)
	kittest.Migrate(t, s.db, s.rs, kittest.Roles(t, "roles:\n  reader: [audit:read]\n  editor: [report:read, report:write]\n"))
	_, err = s.list(t, ben)
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestDisabledUserIsDeniedWithLiveSession(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana", "editor")
	tok := s.login(t, "ana")
	ok(t, s.update(tok, "r1"))

	// The flag alone denies, even while the session row is still there.
	if _, err := s.db.Writer().ExecContext(ctx, "UPDATE users SET disabled = TRUE WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	wantCode(t, s.update(tok, "r1"), connect.CodeUnauthenticated)
	if ok, err := s.authz.Allow(ctx, principal.Principal{Kind: principal.User, UserID: id, Roles: []string{"editor"}}, refv1.PermReportWrite, "", ""); err != nil || ok {
		t.Fatalf("authorizer allowed a disabled user: %v, %v", ok, err)
	}

	// Disable through the kit also revokes the sessions; enabling does not bring them back.
	if _, err := s.db.Writer().ExecContext(ctx, "UPDATE users SET disabled = FALSE WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	ok(t, s.update(tok, "r1"))
	ok(t, useradmin.New(s.db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, id, true))
	ok(t, useradmin.New(s.db, acl.RoleSet{}, nil).SetDisabled(ctx, useradmin.HostOperator, id, false))
	wantCode(t, s.update(tok, "r1"), connect.CodeUnauthenticated)
}

func TestGrantAllowsOnThatResourceOnly(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana")
	ok(t, acl.Grant(ctx, s.db, id, "report", "r1", "editor"))
	tok := s.login(t, "ana")

	ok(t, s.update(tok, "r1"))
	wantCode(t, s.update(tok, "r2"), connect.CodePermissionDenied)

	// A grant on another resource type does not count.
	ok(t, acl.Grant(ctx, s.db, id, "invoice", "r2", "editor"))
	wantCode(t, s.update(tok, "r2"), connect.CodePermissionDenied)

	ok(t, acl.Ungrant(ctx, s.db, id, "report", "r1", "editor"))
	wantCode(t, s.update(tok, "r1"), connect.CodePermissionDenied)
}

func TestVisibleReturnsGrantedIDs(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana")
	tok := s.login(t, "ana")

	_, err := s.list(t, tok)
	wantCode(t, err, connect.CodePermissionDenied)

	ok(t, acl.Grant(ctx, s.db, id, "report", "r3", "reader"))
	ok(t, acl.Grant(ctx, s.db, id, "report", "r1", "editor"))
	ok(t, acl.Grant(ctx, s.db, id, "invoice", "r2", "editor"))
	got, err := s.list(t, tok)
	ok(t, err)
	if !slices.Equal(got, []string{"r1", "r3"}) {
		t.Fatalf("list = %v, want [r1 r3]", got)
	}

	ok(t, acl.Assign(ctx, s.db, id, "reader"))
	got, err = s.list(t, tok)
	ok(t, err)
	if !slices.Equal(got, []string{"r1", "r2", "r3"}) {
		t.Fatalf("list with a global role = %v", got)
	}
}

func TestRolesNeverCombineAcrossSources(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana", "editor")
	tok := s.login(t, "ana")
	ok(t, s.update(tok, "r1"))

	// A directory identity makes the assignment rows irrelevant: roles come from directory groups only.
	if _, err := s.db.Writer().ExecContext(ctx,
		"INSERT INTO identities (user_id, issuer, subject) VALUES ($1, 'https://sso.example.test', 'sub-1')", id); err != nil {
		t.Fatal(err)
	}
	roles, err := acl.UserRoles(ctx, s.db, id)
	if err != nil || len(roles) != 0 {
		t.Fatalf("roles of a directory user = %v, %v; want none from assignments", roles, err)
	}
	wantCode(t, s.update(tok, "r1"), connect.CodePermissionDenied)
}

func TestSessionReachesTheAPIOnlyWithTheInternalToken(t *testing.T) {
	s := newStack(t)
	s.user(t, "ana", "editor")
	tok := s.login(t, "ana")

	r := connect.NewRequest(&refv1.UpdateReportRequest{ReportId: "r1", Title: "t"})
	r.Header().Set("X-Session-Token", tok)
	_, err := s.client.UpdateReport(context.Background(), r)
	wantCode(t, err, connect.CodeUnauthenticated)

	r.Header().Set("Authorization", "Bearer "+strings.Repeat("x", 32))
	_, err = s.client.UpdateReport(context.Background(), r)
	wantCode(t, err, connect.CodeUnauthenticated)

	// The internal token alone is the internal service; with a session it is the session's user.
	_, err = s.client.PurgeReports(context.Background(), req(&refv1.PurgeReportsRequest{OlderThanDays: 1}, ""))
	ok(t, err)
	_, err = s.client.PurgeReports(context.Background(), req(&refv1.PurgeReportsRequest{OlderThanDays: 1}, tok))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = s.client.UpdateReport(context.Background(), req(&refv1.UpdateReportRequest{ReportId: "r1", Title: "t"}, ""))
	wantCode(t, err, connect.CodePermissionDenied)

	_, err = s.client.UpdateReport(context.Background(), req(&refv1.UpdateReportRequest{ReportId: "r1", Title: "t"}, "not-a-session"))
	wantCode(t, err, connect.CodeUnauthenticated)
}

func TestScopesNarrowAUsersPermissions(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana", "editor")
	ok(t, acl.Grant(ctx, s.db, id, "report", "r9", "editor"))
	p := principal.Principal{Kind: principal.User, UserID: id, Roles: []string{"editor"}}

	allow := func(p principal.Principal, perm, rid string) bool {
		t.Helper()
		got, err := s.authz.Allow(ctx, p, perm, "report", rid)
		ok(t, err)
		return got
	}
	if !allow(p, refv1.PermReportWrite, "r1") {
		t.Fatal("no scopes should mean no narrowing")
	}
	p.Scopes = []string{"reports.read"}
	if allow(p, refv1.PermReportWrite, "r1") || allow(p, refv1.PermReportWrite, "r9") || !allow(p, refv1.PermReportRead, "r1") {
		t.Fatal("reports.read scope did not narrow to read")
	}
	all, ids, err := s.authz.Visible(ctx, p, refv1.PermReportWrite, "report")
	if err != nil || all || len(ids) != 0 {
		t.Fatalf("Visible under a read scope = %v %v %v", all, ids, err)
	}
	p.Scopes = []string{"reports.read", "reports.write"}
	if !allow(p, refv1.PermReportWrite, "r1") {
		t.Fatal("union of scopes not honoured")
	}
	p.Scopes = []string{"unknown.scope"}
	if allow(p, refv1.PermReportRead, "r1") {
		t.Fatal("an unknown scope granted something")
	}
}

func TestServicePermissionsComeFromRolesFile(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	billing := principal.Principal{Kind: principal.Service, Service: "billing", Roles: []string{"editor"}}
	if got, err := s.authz.Allow(ctx, billing, refv1.PermReportRead, "report", "r1"); err != nil || !got {
		t.Fatalf("billing read = %v, %v", got, err)
	}
	if got, err := s.authz.Allow(ctx, billing, refv1.PermReportWrite, "report", "r1"); err != nil || got {
		t.Fatalf("billing write = %v, %v; principal roles must not count for a service", got, err)
	}
	if all, _, err := s.authz.Visible(ctx, billing, refv1.PermReportRead, "report"); err != nil || !all {
		t.Fatalf("billing visible = %v, %v", all, err)
	}
	other := principal.Principal{Kind: principal.Service, Service: "unknown"}
	if got, _ := s.authz.Allow(ctx, other, refv1.PermReportRead, "", ""); got {
		t.Fatal("unlisted service allowed")
	}
	if got, _ := s.authz.Allow(ctx, principal.Principal{}, refv1.PermReportRead, "", ""); got {
		t.Fatal("anonymous allowed")
	}
}

// TestDirectoryRolesServeADirectoryUserOnly: a directory user's roles are those recorded at their last sign-in
// through the provider; a local user's never are.
func TestDirectoryRolesServeADirectoryUserOnly(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	id := s.user(t, "ana", "reader")
	if _, err := s.db.Writer().ExecContext(ctx, "INSERT INTO directory_roles (user_id, role) VALUES ($1, 'editor')", id); err != nil {
		t.Fatal(err)
	}
	if roles, err := acl.UserRoles(ctx, s.db, id); err != nil || !slices.Equal(roles, []string{"reader"}) {
		t.Fatalf("roles of a local user = %v, %v; want [reader]", roles, err)
	}
	if _, err := s.db.Writer().ExecContext(ctx,
		"INSERT INTO identities (user_id, issuer, subject) VALUES ($1, 'https://sso.example.test', 'sub-1')", id); err != nil {
		t.Fatal(err)
	}
	if roles, err := acl.UserRoles(ctx, s.db, id); err != nil || !slices.Equal(roles, []string{"editor"}) {
		t.Fatalf("roles of a directory user = %v, %v; want [editor]", roles, err)
	}
}
