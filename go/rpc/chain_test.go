package rpc_test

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

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/internal/refsvc"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

// headerAuth turns test headers into principals: x-test-user or x-test-service, with x-test-roles.
type headerAuth struct{}

func (headerAuth) Authenticate(_ context.Context, h http.Header) (principal.Principal, bool, error) {
	var roles []string
	if r := h.Get("x-test-roles"); r != "" {
		roles = strings.Split(r, ",")
	}
	switch {
	case h.Get("x-test-bad") != "":
		return principal.Principal{}, false, errors.New("bad credential")
	case h.Get("x-test-user") != "":
		return principal.Principal{Kind: principal.User, UserID: h.Get("x-test-user"), Username: h.Get("x-test-user"), Roles: roles}, true, nil
	case h.Get("x-test-service") != "":
		return principal.Principal{Kind: principal.Service, Service: h.Get("x-test-service"), Roles: roles}, true, nil
	}
	return principal.Principal{}, false, nil
}

type allowCall struct{ permission, resourceType, resourceID string }

// roleAuthz grants permissions by role, plus per-resource grants by user id; it records every call.
type roleAuthz struct {
	mu      sync.Mutex
	roles   map[string][]string                       // role -> permissions
	grants  map[string]map[string]map[string][]string // user -> resource type -> id -> permissions
	allows  []allowCall
	visible int
}

func (a *roleAuthz) hasRole(p principal.Principal, permission string) bool {
	for _, r := range p.Roles {
		if slices.Contains(a.roles[r], permission) {
			return true
		}
	}
	return false
}

func (a *roleAuthz) Allow(_ context.Context, p principal.Principal, permission, resourceType, resourceID string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allows = append(a.allows, allowCall{permission, resourceType, resourceID})
	if a.hasRole(p, permission) {
		return true, nil
	}
	return slices.Contains(a.grants[p.UserID][resourceType][resourceID], permission), nil
}

func (a *roleAuthz) Visible(_ context.Context, p principal.Principal, permission, resourceType string) (bool, []string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.visible++
	if a.hasRole(p, permission) {
		return true, nil, nil
	}
	var ids []string
	for id, perms := range a.grants[p.UserID][resourceType] {
		if slices.Contains(perms, permission) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return false, ids, nil
}

// consulted counts Allow and Visible calls together.
func (a *roleAuthz) consulted() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.allows) + a.visible
}

func (a *roleAuthz) removeRole(role string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.roles, role)
}

func (a *roleAuthz) allowCalls() []allowCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.allows)
}

// syncBuffer is written by the server goroutine and read by the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type env struct {
	client refv1connect.ReportServiceClient
	authz  *roleAuthz
	svc    *refsvc.Server
	logs   *syncBuffer
}

func newEnv(t *testing.T, methods map[string]rpc.MethodAccess) *env {
	t.Helper()
	e := &env{
		authz: &roleAuthz{roles: map[string][]string{
			"reader": {refv1.PermReportRead},
			"editor": {refv1.PermReportRead, refv1.PermReportWrite},
		}},
		svc:  refsvc.NewServer(),
		logs: &syncBuffer{},
	}
	opt := rpc.NewHandler(methods, []rpc.Authenticator{headerAuth{}}, e.authz, rpc.WithLogger(slog.New(slog.NewJSONHandler(e.logs, nil))))
	mux := http.NewServeMux()
	mux.Handle(refv1connect.NewReportServiceHandler(e.svc, opt))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	e.client = refv1connect.NewReportServiceClient(ts.Client(), ts.URL)
	return e
}

func withHeaders[T any](msg *T, kv ...string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	for i := 0; i < len(kv); i += 2 {
		req.Header().Set(kv[i], kv[i+1])
	}
	return req
}

func wantCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Fatalf("got code %v (err %v), want %v", got, err, want)
	}
}

func TestPublicMethodNeedsNoPrincipal(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	res, err := e.client.GetStatus(context.Background(), connect.NewRequest(&refv1.GetStatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Msg.GetOk() {
		t.Fatal("status not ok")
	}
}

func TestPermissionDeniedWithoutRole(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	req := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, "x-test-user", "u1", "x-test-roles", "reader")
	_, err := e.client.UpdateReport(context.Background(), req)
	wantCode(t, err, connect.CodePermissionDenied)
	if n := e.svc.Calls(refv1connect.ReportServiceUpdateReportProcedure); n != 0 {
		t.Fatalf("service method ran %d times", n)
	}

	req = withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, "x-test-user", "u1", "x-test-roles", "editor")
	if _, err := e.client.UpdateReport(context.Background(), req); err != nil {
		t.Fatalf("editor refused: %v", err)
	}
}

func TestUnauthenticated(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	_, err := e.client.ListReports(context.Background(), connect.NewRequest(&refv1.ListReportsRequest{Limit: 10}))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = e.client.UpdateReport(context.Background(), connect.NewRequest(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}))
	wantCode(t, err, connect.CodeUnauthenticated)

	// An authenticator error refuses the call even on a public method; it never falls through.
	_, err = e.client.GetStatus(context.Background(), withHeaders(&refv1.GetStatusRequest{}, "x-test-bad", "1"))
	wantCode(t, err, connect.CodeUnauthenticated)

	if n := e.authz.consulted(); n != 0 {
		t.Fatalf("authorizer consulted %d times for unauthenticated calls", n)
	}
}

func TestInvalidRequestIsRejectedBeforeAuthorize(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	// ListReports is decided by Visible, UpdateReport by Allow; neither may be reached.
	list := withHeaders(&refv1.ListReportsRequest{Limit: 0}, "x-test-user", "u1", "x-test-roles", "reader")
	_, err := e.client.ListReports(context.Background(), list)
	wantCode(t, err, connect.CodeInvalidArgument)
	update := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: ""}, "x-test-user", "u1", "x-test-roles", "editor")
	_, err = e.client.UpdateReport(context.Background(), update)
	wantCode(t, err, connect.CodeInvalidArgument)

	if n := e.authz.consulted(); n != 0 {
		t.Fatalf("authorizer consulted %d times for invalid requests", n)
	}
}

func TestRemovedRoleDeniesTheNextCall(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	call := func() error {
		req := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, "x-test-user", "u1", "x-test-roles", "editor")
		_, err := e.client.UpdateReport(context.Background(), req)
		return err
	}
	if err := call(); err != nil {
		t.Fatalf("editor refused: %v", err)
	}
	e.authz.removeRole("editor")
	wantCode(t, call(), connect.CodePermissionDenied)
}

func TestServiceOnlyMethodRefusesUsers(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	msg := &refv1.PurgeReportsRequest{OlderThanDays: 30}
	_, err := e.client.PurgeReports(context.Background(), withHeaders(msg, "x-test-user", "u1", "x-test-roles", "editor"))
	wantCode(t, err, connect.CodePermissionDenied)

	if _, err := e.client.PurgeReports(context.Background(), withHeaders(msg, "x-test-service", principal.InternalService)); err != nil {
		t.Fatalf("internal service refused: %v", err)
	}
	if n := e.svc.Calls(refv1connect.ReportServicePurgeReportsProcedure); n != 1 {
		t.Fatalf("service method ran %d times, want 1", n)
	}
}

func TestAuthenticatedMethodAdmitsUsersOnly(t *testing.T) {
	methods := maps.Clone(refv1.Methods)
	methods[refv1connect.ReportServiceGetStatusProcedure] = rpc.MethodAccess{Authenticated: true}
	e := newEnv(t, methods)
	ctx := context.Background()
	_, err := e.client.GetStatus(ctx, connect.NewRequest(&refv1.GetStatusRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated)
	for _, svc := range []string{principal.InternalService, "billing"} {
		_, err = e.client.GetStatus(ctx, withHeaders(&refv1.GetStatusRequest{}, "x-test-service", svc))
		wantCode(t, err, connect.CodePermissionDenied)
	}
	if n := e.svc.Calls(refv1connect.ReportServiceGetStatusProcedure); n != 0 {
		t.Fatalf("service method ran %d times for non-users", n)
	}

	if _, err := e.client.GetStatus(ctx, withHeaders(&refv1.GetStatusRequest{}, "x-test-user", "u1")); err != nil {
		t.Fatalf("user without roles refused: %v", err)
	}
	if n := e.authz.consulted(); n != 0 {
		t.Fatalf("authorizer consulted %d times; the method needs no permission", n)
	}
}

func TestOtherServiceNeedsAPermission(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	_, err := e.client.PurgeReports(context.Background(), withHeaders(&refv1.PurgeReportsRequest{OlderThanDays: 30}, "x-test-service", "other"))
	wantCode(t, err, connect.CodePermissionDenied)

	req := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, "x-test-service", "other", "x-test-roles", "editor")
	if _, err := e.client.UpdateReport(context.Background(), req); err != nil {
		t.Fatalf("service allowed by the authorizer refused: %v", err)
	}
	if n := e.svc.Calls(refv1connect.ReportServicePurgeReportsProcedure); n != 0 {
		t.Fatalf("service-only method ran %d times", n)
	}
}

func TestResourceIDReachesAuthorizer(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	e.authz.grants = map[string]map[string]map[string][]string{"u2": {"report": {"r2": {refv1.PermReportWrite}}}}

	ok := withHeaders(&refv1.UpdateReportRequest{ReportId: "r2", Title: "x"}, "x-test-user", "u2")
	if _, err := e.client.UpdateReport(context.Background(), ok); err != nil {
		t.Fatalf("grant on r2 refused: %v", err)
	}
	other := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "x"}, "x-test-user", "u2")
	_, err := e.client.UpdateReport(context.Background(), other)
	wantCode(t, err, connect.CodePermissionDenied)

	want := []allowCall{{refv1.PermReportWrite, "report", "r2"}, {refv1.PermReportWrite, "report", "r1"}}
	if got := e.authz.allowCalls(); !slices.Equal(got, want) {
		t.Fatalf("authorizer calls %v, want %v", got, want)
	}
}

func TestListMethodReceivesVisibleResources(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	e.authz.grants = map[string]map[string]map[string][]string{"u2": {"report": {"r1": {refv1.PermReportRead}, "r3": {refv1.PermReportRead}}}}

	ids := func(res *connect.Response[refv1.ListReportsResponse]) []string {
		var out []string
		for _, r := range res.Msg.GetReports() {
			out = append(out, r.GetId())
		}
		slices.Sort(out)
		return out
	}

	res, err := e.client.ListReports(context.Background(), withHeaders(&refv1.ListReportsRequest{Limit: 10}, "x-test-user", "u2"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); !slices.Equal(got, []string{"r1", "r3"}) {
		t.Fatalf("granted user sees %v", got)
	}

	res, err = e.client.ListReports(context.Background(), withHeaders(&refv1.ListReportsRequest{Limit: 10}, "x-test-user", "u1", "x-test-roles", "reader"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); !slices.Equal(got, []string{"r1", "r2", "r3"}) {
		t.Fatalf("reader sees %v", got)
	}

	_, err = e.client.ListReports(context.Background(), withHeaders(&refv1.ListReportsRequest{Limit: 10}, "x-test-user", "u3"))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestMethodMissingFromTableIsRefused(t *testing.T) {
	methods := maps.Clone(refv1.Methods)
	delete(methods, refv1connect.ReportServiceGetStatusProcedure)
	e := newEnv(t, methods)
	_, err := e.client.GetStatus(context.Background(), connect.NewRequest(&refv1.GetStatusRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestTableMutationAfterConstructionHasNoEffect(t *testing.T) {
	methods := maps.Clone(refv1.Methods)
	e := newEnv(t, methods)
	methods[refv1connect.ReportServicePurgeReportsProcedure] = rpc.MethodAccess{Public: true}
	_, err := e.client.PurgeReports(context.Background(), connect.NewRequest(&refv1.PurgeReportsRequest{OlderThanDays: 1}))
	wantCode(t, err, connect.CodeUnauthenticated)
}

func TestPanicBecomesInternal(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	e.svc.PanicOn(refv1connect.ReportServiceGetStatusProcedure)
	_, err := e.client.GetStatus(context.Background(), connect.NewRequest(&refv1.GetStatusRequest{}))
	wantCode(t, err, connect.CodeInternal)
	if n := len(logLines(t, e.logs)); n != 1 {
		t.Fatalf("%d log lines for a panicking call, want 1", n)
	}
}

func logLines(t *testing.T, logs *syncBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		out = append(out, m)
	}
	return out
}

func TestOneLogLinePerCallWithTraceID(t *testing.T) {
	e := newEnv(t, refv1.Methods)
	const secret = "s3cr3t-token-value"
	req := withHeaders(&refv1.UpdateReportRequest{ReportId: "r1", Title: "body-" + secret},
		"x-trace-id", "trace-abc123", "x-test-user", "u1", "x-test-roles", "editor", "authorization", "Bearer "+secret)
	if _, err := e.client.UpdateReport(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	_, _ = e.client.GetStatus(context.Background(), connect.NewRequest(&refv1.GetStatusRequest{}))
	_, _ = e.client.ListReports(context.Background(), withHeaders(&refv1.ListReportsRequest{}, "x-trace-id", "bad trace id\twith tab", "x-test-user", "u1"))

	lines := logLines(t, e.logs)
	if len(lines) != 3 {
		t.Fatalf("%d log lines for 3 calls:\n%s", len(lines), e.logs)
	}
	if got := lines[0]["trace_id"]; got != "trace-abc123" {
		t.Fatalf("trace_id %v, want the x-trace-id header", got)
	}
	if lines[0]["procedure"] != refv1connect.ReportServiceUpdateReportProcedure || lines[0]["code"] != "ok" {
		t.Fatalf("first line %v", lines[0])
	}
	for i, l := range lines[1:] {
		id, _ := l["trace_id"].(string)
		if len(id) != 32 {
			t.Fatalf("line %d: generated trace_id %q", i+1, id)
		}
	}
	if lines[2]["code"] != "invalid_argument" {
		t.Fatalf("third line %v", lines[2])
	}
	if strings.Contains(e.logs.String(), secret) || strings.Contains(e.logs.String(), "with tab") {
		t.Fatalf("log carries a header value or request body:\n%s", e.logs)
	}
}
