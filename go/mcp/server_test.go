package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

const listProcedure = refv1connect.ReportServiceListReportsProcedure

// TestToolCallHitsTheSameMethodAsConnect: a tool call and a Connect call run the one service method,
// through the same chain rules, with the same answer.
func TestToolCallHitsTheSameMethodAsConnect(t *testing.T) {
	e := newEnv(t, envOptions{})
	id := e.localUser(t, "reader-one", "reader")
	token, _ := e.pat(t, id, "reports.read")

	tool := reportIDs(t, e.listReports(t, token))
	if n := e.svc.Calls(listProcedure); n != 1 {
		t.Fatalf("after the tool call the method ran %d times, want 1", n)
	}

	sess, _, err := e.sessions.Create(context.Background(), id, "local")
	if err != nil {
		t.Fatal(err)
	}
	req := connect.NewRequest(&refv1.ListReportsRequest{Limit: 10})
	req.Header().Set("Authorization", "Bearer "+internalToken)
	req.Header().Set(rpc.SessionHeader, sess)
	res, err := refv1connect.NewReportServiceClient(http.DefaultClient, e.internal.URL).ListReports(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if n := e.svc.Calls(listProcedure); n != 2 {
		t.Fatalf("after the Connect call the method ran %d times, want 2", n)
	}
	var viaConnect []string
	for _, r := range res.Msg.GetReports() {
		viaConnect = append(viaConnect, r.GetId())
	}
	if !slices.Equal(tool, viaConnect) || len(tool) != 3 {
		t.Fatalf("tool returned %v, Connect returned %v", tool, viaConnect)
	}
}

// TestToolCallDeniedByRole: a user without the permission is refused by the chain, as on Connect, and
// the method never runs.
func TestToolCallDeniedByRole(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "nobody-in-particular"), "reports.read")
	r := e.listReports(t, token)
	if r.status != http.StatusOK || !r.isError || r.text != "permission_denied: permission denied" {
		t.Fatalf("got status %d, tool error %t, text %q; want the chain's permission_denied", r.status, r.isError, r.text)
	}
	if n := e.svc.Calls(listProcedure); n != 0 {
		t.Fatalf("the method ran %d times", n)
	}
}

// TestScopeNarrowsRole: the admin role holds report:read, but a token limited to users.read does not.
func TestScopeNarrowsRole(t *testing.T) {
	e := newEnv(t, envOptions{})
	id := e.localUser(t, "admin-one", "admin")
	narrow, _ := e.pat(t, id, "users.read")
	if r := e.listReports(t, narrow); !r.isError || !strings.HasPrefix(r.text, "permission_denied") {
		t.Fatalf("a users.read token listed reports: %+v", r)
	}
	wide, _ := e.pat(t, id, "reports.read")
	reportIDs(t, e.listReports(t, wide))
	if n := e.svc.Calls(listProcedure); n != 1 {
		t.Fatalf("the method ran %d times, want 1", n)
	}
}

func TestToolsListServesTheGeneratedSchema(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-two", "reader"), "reports.read")
	r := e.rpc(t, token, "tools/list", map[string]any{})
	var list struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(r.rawResult, &list); err != nil {
		t.Fatalf("tools/list: %v (%+v)", err, r)
	}
	if len(list.Tools) != 1 || list.Tools[0].Name != "list_reports" || list.Tools[0].Description == "" {
		t.Fatalf("tools %+v", list.Tools)
	}
	if req, _ := list.Tools[0].InputSchema["required"].([]any); !slices.Contains(req, any("limit")) {
		t.Fatalf("input schema %v does not require limit", list.Tools[0].InputSchema)
	}
}

func TestInvalidArgumentsAreTheValidatorsAnswer(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-three", "reader"), "reports.read")
	r := e.rpc(t, token, "tools/call", map[string]any{"name": "list_reports", "arguments": map[string]any{"limit": 0}})
	if !r.isError || !strings.HasPrefix(r.text, "invalid_argument: ") {
		t.Fatalf("limit 0: %+v", r)
	}
	if n := e.svc.Calls(listProcedure); n != 0 {
		t.Fatalf("the method ran %d times", n)
	}
}

// TestToolErrorsLeakNoInternals: a panic in the method is "internal error", as the chain answers Connect.
func TestToolErrorsLeakNoInternals(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-four", "reader"), "reports.read")
	e.svc.PanicOn(listProcedure)
	if r := e.listReports(t, token); !r.isError || r.text != "internal: internal error" {
		t.Fatalf("got %+v", r)
	}
}

// TestInternalTokenRefusedOnMCPListener: the internal service token is no credential on the MCP listener.
func TestInternalTokenRefusedOnMCPListener(t *testing.T) {
	e := newEnv(t, envOptions{})
	r := e.listReports(t, internalToken)
	if r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("status %d, challenge %q", r.status, r.header.Get("WWW-Authenticate"))
	}
	// Dispatched directly behind the MCP chain, it is refused too.
	_, err := ConnectDispatcher(e.connect).Dispatch(context.Background(), listProcedure,
		http.Header{"Authorization": {"Bearer " + internalToken}}, json.RawMessage(`{"limit":10}`))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("dispatch with the internal token: %v", err)
	}
	if n := e.svc.Calls(listProcedure); n != 0 {
		t.Fatalf("the method ran %d times", n)
	}
}

// TestBearerTokenIsNeverTheInternalCaller: an access token on the internal listener is refused.
func TestBearerTokenIsNeverTheInternalCaller(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-five", "reader"), "reports.read")
	client := refv1connect.NewReportServiceClient(http.DefaultClient, e.internal.URL)
	for _, call := range []func() error{
		func() error {
			req := connect.NewRequest(&refv1.ListReportsRequest{Limit: 10})
			req.Header().Set("Authorization", "Bearer "+token)
			_, err := client.ListReports(context.Background(), req)
			return err
		},
		func() error {
			req := connect.NewRequest(&refv1.PurgeReportsRequest{OlderThanDays: 1})
			req.Header().Set("Authorization", "Bearer "+token)
			_, err := client.PurgeReports(context.Background(), req)
			return err
		},
	} {
		if err := call(); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("an access token on the internal listener: %v, want unauthenticated", err)
		}
	}
	if e.svc.Calls(listProcedure)+e.svc.Calls(refv1connect.ReportServicePurgeReportsProcedure) != 0 {
		t.Fatal("a method ran")
	}
}

// TestMCPCannotManageUsersOrMintTokens: behind the MCP listener only tool methods have a rule, so the
// kit's admin and token services refuse even an administrator's token carrying users.manage.
func TestMCPCannotManageUsersOrMintTokens(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "admin-two", "admin"), "users.manage", "reports.read")
	d := ConnectDispatcher(e.connect)
	h := http.Header{"Authorization": {"Bearer " + token}}
	for _, procedure := range []string{
		identityv1connect.AdminServiceCreateUserProcedure,
		identityv1connect.AdminServiceAssignRoleProcedure,
		identityv1connect.AdminServiceListUsersProcedure,
		identityv1connect.AccessTokenServiceCreateTokenProcedure,
		identityv1connect.AccessTokenServiceListTokensProcedure,
	} {
		_, err := d.Dispatch(context.Background(), procedure, h, json.RawMessage(`{}`))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s behind the MCP chain: %v, want permission_denied", procedure, err)
		}
	}
	if _, err := Methods(identityv1.Methods, []Tool{{Name: "create_token", Method: identityv1connect.AccessTokenServiceCreateTokenProcedure}}); err == nil {
		t.Fatal("a kit service method was accepted as a tool")
	}
	var users int
	if err := e.db.Reader().QueryRow(`SELECT count(*) FROM users`).Scan(&users); err != nil || users != 1 {
		t.Fatalf("users %d, err %v", users, err)
	}
}

func TestMissingCredentials401(t *testing.T) {
	e := newEnv(t, envOptions{})
	r := e.listReports(t, "")
	if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("status %d, challenge %q", r.status, r.header.Get("WWW-Authenticate"))
	}
}

func TestBodyOverTheCapRefused(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-six", "reader"), "reports.read")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_reports","arguments":{"limit":10,"titleContains":"` +
		strings.Repeat("x", MaxBodyBytes) + `"}}}`
	req, _ := http.NewRequest(http.MethodPost, e.mcp.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", res.StatusCode)
	}
}

func TestOnlyTheMCPPathIsServed(t *testing.T) {
	e := newEnv(t, envOptions{})
	token, _ := e.pat(t, e.localUser(t, "reader-seven", "reader"), "reports.read")
	for _, p := range []string{listProcedure, "/healthz", "/.well-known/oauth-protected-resource/mcp", "/mcp/x"} {
		req, _ := http.NewRequest(http.MethodPost, e.mcp.URL+p, bytes.NewReader([]byte(`{"limit":10}`)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: status %d, want 404", p, res.StatusCode)
		}
	}
	if n := e.svc.Calls(listProcedure); n != 0 {
		t.Fatalf("the method ran %d times", n)
	}
}

func TestLoadToolsAndMethods(t *testing.T) {
	tools, err := LoadTools(refv1.MCPTools)
	if err != nil || len(tools) != 1 || tools[0].Method != listProcedure {
		t.Fatalf("tools %+v, err %v", tools, err)
	}
	if _, err := LoadTools(refv1.MCPTools, refv1.MCPTools); err == nil || !strings.Contains(err.Error(), "list_reports") {
		t.Fatalf("a tool defined twice: %v", err)
	}
	if _, err := Methods(refv1.Methods, []Tool{{Name: "update_report", Method: refv1connect.ReportServiceUpdateReportProcedure}}); err == nil {
		t.Fatal("a method without the mcp_tool option was accepted")
	}
	m, err := Methods(refv1.Methods, tools)
	if err != nil || len(m) != 1 || m[listProcedure].Permission != refv1.PermReportRead {
		t.Fatalf("methods %v, err %v", m, err)
	}
}

func TestNewGuardFollowsTheIdentitySources(t *testing.T) {
	db, roles := kittest.OpenWith(t, kittest.AdminRolesYAML)
	sso := Settings{OAuthIssuer: "https://auth.example", OAuthResource: "https://ref.example/mcp"}
	kinds := func(g Guard) []string {
		var out []string
		for _, a := range g.Authenticators {
			switch a.(type) {
			case *OAuthVerifier:
				out = append(out, "oauth")
			case *PATVerifier:
				out = append(out, "pat")
			}
		}
		return out
	}
	for _, c := range []struct {
		sources []string
		s       Settings
		want    []string
	}{
		{[]string{"local"}, Settings{}, []string{"pat"}},
		{[]string{"sso"}, sso, []string{"oauth"}},
		{[]string{"local", "sso"}, sso, []string{"oauth"}},
		{[]string{"sso"}, Settings{OAuthIssuer: sso.OAuthIssuer, OAuthResource: sso.OAuthResource, AcceptAccessTokens: true}, []string{"oauth", "pat"}},
		// Plain http only on a loopback host, as the UI's relying party allows: a test's stub provider.
		{[]string{"sso"}, Settings{OAuthIssuer: "http://127.0.0.1:13001", OAuthResource: sso.OAuthResource}, []string{"oauth"}},
		{[]string{"sso"}, Settings{OAuthIssuer: "http://localhost:13001", OAuthResource: sso.OAuthResource}, []string{"oauth"}},
	} {
		g, err := NewGuard(c.sources, c.s, "", db, roles, tenant, nil)
		if err != nil {
			t.Fatalf("%v: %v", c.sources, err)
		}
		if got := kinds(g); !slices.Equal(got, c.want) || (g.OAuth != nil) != slices.Contains(c.want, "oauth") {
			t.Errorf("%v %+v: authenticators %v, want %v", c.sources, c.s, got, c.want)
		}
	}
	const secretish = "do-not-echo-this-value"
	for _, c := range []struct {
		sources []string
		s       Settings
		names   string
	}{
		{[]string{"sso"}, Settings{OAuthResource: sso.OAuthResource}, "MCP_OAUTH_ISSUER"},
		{[]string{"sso"}, Settings{OAuthIssuer: "http://" + secretish, OAuthResource: sso.OAuthResource}, "MCP_OAUTH_ISSUER"},
		{[]string{"sso"}, Settings{OAuthIssuer: "http://127.0.0.1.nip.io", OAuthResource: sso.OAuthResource}, "MCP_OAUTH_ISSUER"},
		{[]string{"sso"}, Settings{OAuthIssuer: sso.OAuthIssuer + "/", OAuthResource: sso.OAuthResource}, "MCP_OAUTH_ISSUER"},
		{[]string{"sso"}, Settings{OAuthIssuer: sso.OAuthIssuer}, "MCP_OAUTH_RESOURCE"},
		{[]string{"sso"}, Settings{OAuthIssuer: sso.OAuthIssuer, OAuthResource: "https://" + secretish + "/other"}, "MCP_OAUTH_RESOURCE"},
		{[]string{"local"}, Settings{OAuthIssuer: "https://" + secretish}, "MCP_OAUTH_ISSUER"},
		{[]string{"local"}, Settings{AcceptAccessTokens: true}, "MCP_ACCEPT_ACCESS_TOKENS"},
	} {
		_, err := NewGuard(c.sources, c.s, "", db, roles, tenant, nil)
		if err == nil || !strings.Contains(err.Error(), c.names) || strings.Contains(err.Error(), secretish) {
			t.Errorf("%v %+v: err %v, want one naming %s without the value", c.sources, c.s, err, c.names)
		}
	}
}

func TestDispatchForwardsOnlyTheCredential(t *testing.T) {
	var got http.Header
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{}`))
	})
	in := http.Header{"Authorization": {"Bearer x"}, "Cookie": {"authelia_session=y"}, "X-Session-Token": {"z"}, "X-Trace-Id": {"t1"}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := ConnectDispatcher(h).Dispatch(ctx, listProcedure, in, nil); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer x" || got.Get("X-Trace-Id") != "t1" || got.Get("Cookie") != "" || got.Get(rpc.SessionHeader) != "" {
		t.Fatalf("forwarded %v", got)
	}
}
