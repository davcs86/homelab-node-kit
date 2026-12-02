package mcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/adminsvc"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc"
	refv1 "github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1"
	"github.com/davcs86/homelab-node-kit/go/internal/refsvc/gen/ref/v1/refv1connect"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// The test tenant: required scope "ref", groups "ref-<role>".
const (
	tenant   = "ref"
	resource = "https://ref.example/mcp"
)

// internalToken is generated per test binary; it is never a literal.
var internalToken = base64.RawURLEncoding.EncodeToString(randomBytes(24))

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// clock is the verifier's time, moved by the tests.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var (
	keysMu   sync.Mutex
	testKeys = map[string]*rsa.PrivateKey{}
)

// signingKey returns the RSA key for kid, generated once per test binary.
func signingKey(t *testing.T, kid string) *rsa.PrivateKey {
	t.Helper()
	keysMu.Lock()
	defer keysMu.Unlock()
	if k, ok := testKeys[kid]; ok {
		return k
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	testKeys[kid] = k
	return k
}

// stubIssuer is an OpenID provider: discovery, JWKS and userinfo, as webhooks-mcp's tests stub Authelia.
type stubIssuer struct {
	t     *testing.T
	srv   *httptest.Server
	clock *clock

	mu       sync.Mutex
	kids     []string
	down     bool
	requests map[string]int
	groups   map[string][]string // sub -> groups, served by userinfo
	names    map[string]string   // sub -> preferred_username, served by userinfo
	status   map[string]int      // sub -> userinfo status other than 200
	gates    map[string]chan struct{}
}

func newIssuer(t *testing.T, c *clock) *stubIssuer {
	i := &stubIssuer{t: t, clock: c, kids: []string{"k1"}, requests: map[string]int{}, groups: map[string][]string{},
		names: map[string]string{}, status: map[string]int{}, gates: map[string]chan struct{}{}}
	i.srv = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	t.Cleanup(i.srv.Close)
	return i
}

func (i *stubIssuer) URL() string { return i.srv.URL }

func (i *stubIssuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	i.requests[r.URL.Path]++
	gate := i.gates[r.URL.Path]
	i.mu.Unlock()
	if gate != nil {
		<-gate
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case discoveryPath:
		writeJSON(w, map[string]any{"issuer": i.URL(), "jwks_uri": i.URL() + "/jwks", "userinfo_endpoint": i.URL() + "/userinfo"})
	case "/jwks":
		var keys []any
		for _, kid := range i.kids {
			pub := signingKey(i.t, kid).PublicKey
			keys = append(keys, map[string]any{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			})
		}
		writeJSON(w, map[string]any{"keys": keys})
	case "/userinfo":
		sub := subjectOf(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if sub == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		if code := i.status[sub]; code != 0 {
			http.Error(w, "refused", code)
			return
		}
		info := map[string]any{"sub": sub, "groups": i.groups[sub]}
		if name, ok := i.names[sub]; ok {
			info["preferred_username"] = name
		}
		writeJSON(w, info)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// hold makes requests to path wait until the returned function is called.
func (i *stubIssuer) hold(path string) (release func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	gate := make(chan struct{})
	i.gates[path] = gate
	return sync.OnceFunc(func() {
		i.mu.Lock()
		delete(i.gates, path)
		i.mu.Unlock()
		close(gate)
	})
}

// waitFor waits until path has been requested n times.
func (i *stubIssuer) waitFor(t *testing.T, path string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for i.count(path) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%s requested %d times, want %d", path, i.count(path), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (i *stubIssuer) setUserinfo(sub, name string, status int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if name != "" {
		i.names[sub] = name
	}
	i.status[sub] = status
}

func (i *stubIssuer) setDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.down = down
}

func (i *stubIssuer) addKey(kid string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.kids = append(i.kids, kid)
}

func (i *stubIssuer) setGroups(sub string, groups ...string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.groups[sub] = groups
}

func (i *stubIssuer) count(path string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.requests[path]
}

// token signs claims for sub with kid k1 unless edit changes the header or claims; a nil value removes one.
func (i *stubIssuer) token(sub string, edit func(header, claims map[string]any)) string {
	now := i.clock.Now().Unix()
	header := map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": "k1"}
	claims := map[string]any{
		"iss": i.URL(), "aud": resource, "sub": sub, "exp": now + 3600, "iat": now,
		"scp": []string{tenant, GroupsScope, "reports.read"}, "groups": []string{tenant + "-reader"},
	}
	if edit != nil {
		edit(header, claims)
	}
	for _, m := range []map[string]any{header, claims} {
		for k, v := range m {
			if v == nil {
				delete(m, k)
			}
		}
	}
	seg := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			i.t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signed := seg(header) + "." + seg(claims)
	digest := sha256.Sum256([]byte(signed))
	kid, ok := header["kid"].(string)
	if !ok {
		kid = "k1"
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, signingKey(i.t, kid), crypto.SHA256, digest[:])
	if err != nil {
		i.t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// subjectOf reads sub from an access token's claims, as the issuer's token lookup would find it.
func subjectOf(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if decodeSegment(parts[1], &c) != nil {
		return ""
	}
	return c.Sub
}

// env is a tenant serving refsvc on an internal listener and on an MCP listener, from one service value.
type env struct {
	db       *store.DB
	roles    acl.RoleSet
	svc      *refsvc.Server
	sessions *session.Manager
	tokens   *session.Tokens
	internal *httptest.Server
	mcp      *httptest.Server
	// connect serves Connect behind the MCP listener's chain; tool calls are dispatched to it.
	connect http.Handler
	issuer  *stubIssuer
	oauth   *OAuthVerifier
	clock   *clock
}

type envOptions struct {
	oauth      bool
	acceptPATs bool
	// accounts is the external-accounts setting; empty is the default, provision.
	accounts identity.ExternalAccounts
}

func newEnv(t *testing.T, opts envOptions) *env {
	t.Helper()
	e := &env{clock: &clock{t: time.Now()}}
	e.db, e.roles = kittest.OpenWith(t, kittest.AdminRolesYAML)
	e.svc = refsvc.NewServer()
	e.tokens = session.NewTokens(e.db)
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	authz := acl.NewAuthorizer(e.db, e.roles)

	internal, err := rpc.InternalTokenAuthenticator(internalToken)
	if err != nil {
		t.Fatal(err)
	}
	if e.sessions, err = session.NewManager(e.db, internal, time.Hour); err != nil {
		t.Fatal(err)
	}
	admin, err := adminsvc.New(e.db, e.roles, "local", log)
	if err != nil {
		t.Fatal(err)
	}
	all := maps.Clone(refv1.Methods)
	maps.Copy(all, identityv1.Methods)
	internalChain := rpc.NewHandler(all, []rpc.Authenticator{internal, e.sessions}, authz, rpc.WithLogger(log))
	e.internal = httptest.NewServer(mount(e.svc, admin, internalChain))
	t.Cleanup(e.internal.Close)

	tools, err := LoadTools(refv1.MCPTools)
	if err != nil {
		t.Fatal(err)
	}
	methods, err := Methods(all, tools)
	if err != nil {
		t.Fatal(err)
	}
	guard := Guard{Log: log}
	if opts.oauth {
		e.issuer = newIssuer(t, e.clock)
		e.oauth, err = NewOAuthVerifier(OAuthConfig{
			Issuer: e.issuer.URL(), Resource: resource, RequiredScope: tenant, GroupPrefix: tenant + "-",
			Roles: e.roles, DB: e.db, Client: e.issuer.srv.Client(), Accounts: opts.accounts, Log: log,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.oauth.now = e.clock.Now
		guard.OAuth, guard.Authenticators = e.oauth, []rpc.Authenticator{e.oauth}
	}
	if !opts.oauth || opts.acceptPATs {
		pat, err := NewPATVerifier(e.tokens)
		if err != nil {
			t.Fatal(err)
		}
		guard.Authenticators = append(guard.Authenticators, pat)
	}
	mcpChain := rpc.NewHandler(methods, guard.Authenticators, authz, rpc.WithLogger(log))
	e.connect = mount(e.svc, admin, mcpChain)
	e.mcp = httptest.NewServer(guard.Handler(NewServer(tools, ConnectDispatcher(e.connect))))
	t.Cleanup(e.mcp.Close)
	return e
}

// mount serves the reference service and the kit's admin and token services behind chain.
func mount(svc *refsvc.Server, admin *adminsvc.Service, chain connect.Option) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(refv1connect.NewReportServiceHandler(svc, chain))
	mux.Handle(identityv1connect.NewAdminServiceHandler(admin, chain))
	mux.Handle(identityv1connect.NewAccessTokenServiceHandler(admin, chain))
	return mux
}

// localUser creates a local user with roles and returns its id.
func (e *env) localUser(t *testing.T, username string, roles ...string) string {
	t.Helper()
	id, err := local.Create(context.Background(), e.db, username, strings.Repeat("test-password-", 3), roles...)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// pat issues a personal access token for userID with scopes.
func (e *env) pat(t *testing.T, userID string, scopes ...string) (token, id string) {
	t.Helper()
	token, id, err := e.tokens.Create(context.Background(), userID, "t-"+base64.RawURLEncoding.EncodeToString(randomBytes(4)), scopes, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token, id
}

// ssoUser creates a user linked to the stub issuer's subject sub.
func (e *env) ssoUser(t *testing.T, username, sub string) string {
	t.Helper()
	id := base64.RawURLEncoding.EncodeToString(randomBytes(12))
	w := e.db.Writer()
	if _, err := w.Exec(`INSERT INTO users (id, username, disabled, created_at) VALUES ($1, $2, FALSE, $3)`, id, username, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(`INSERT INTO identities (user_id, issuer, subject) VALUES ($1, $2, $3)`, id, e.issuer.URL(), sub); err != nil {
		t.Fatal(err)
	}
	return id
}

// callResult is a tools/call answer: the HTTP status and, on 200, the tool's result.
type callResult struct {
	status    int
	header    http.Header
	isError   bool
	text      string
	rpcError  string
	rawResult json.RawMessage
}

// rpc posts one JSON-RPC request to the MCP listener with bearer (none when empty).
func (e *env) rpc(t *testing.T, bearer, method string, params any) callResult {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.mcp.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := callResult{status: res.StatusCode, header: res.Header}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		out.text = string(raw)
		return out
	}
	var msg struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatalf("not a JSON-RPC answer: %v\n%s", err, raw)
	}
	if msg.Error != nil {
		out.rpcError = msg.Error.Message
		return out
	}
	out.rawResult = msg.Result
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(msg.Result, &result); err != nil {
		t.Fatal(err)
	}
	out.isError = result.IsError
	if len(result.Content) > 0 {
		out.text = result.Content[0].Text
	}
	return out
}

// listReports calls the list_reports tool.
func (e *env) listReports(t *testing.T, bearer string) callResult {
	t.Helper()
	return e.rpc(t, bearer, "tools/call", map[string]any{"name": "list_reports", "arguments": map[string]any{"limit": 10}})
}

// reportIDs reads the ids out of a successful list_reports result.
func reportIDs(t *testing.T, r callResult) []string {
	t.Helper()
	if r.status != http.StatusOK || r.isError || r.rpcError != "" {
		t.Fatalf("list_reports failed: status %d, tool error %t, rpc error %q, text %q", r.status, r.isError, r.rpcError, r.text)
	}
	var raw struct {
		Reports []struct {
			ID string `json:"id"`
		} `json:"reports"`
	}
	if err := json.Unmarshal([]byte(r.text), &raw); err != nil {
		t.Fatalf("result %q: %v", r.text, err)
	}
	var ids []string
	for _, rep := range raw.Reports {
		ids = append(ids, rep.ID)
	}
	return ids
}
