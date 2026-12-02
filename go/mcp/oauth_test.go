package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

const subject = "subject-1"

// oauthEnv is an OAuth tenant with one user linked to the stub issuer's subject.
func oauthEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, envOptions{oauth: true})
	e.ssoUser(t, "sso-reader", subject)
	return e
}

// viaUserinfo drops the token's groups and asks for openid, the one case in which userinfo may answer.
func viaUserinfo(_, c map[string]any) {
	c["groups"], c["scp"] = nil, []string{tenant, GroupsScope, "openid", "reports.read"}
}

func withOpenID(_, c map[string]any) {
	c["scp"] = []string{tenant, GroupsScope, "openid", "reports.read"}
}

func challengeOf(r callResult) string { return r.header.Get("WWW-Authenticate") }

func wantUnauthorized(t *testing.T, r callResult) {
	t.Helper()
	want := `Bearer error="invalid_token", resource_metadata="https://ref.example/.well-known/oauth-protected-resource/mcp"`
	if r.status != http.StatusUnauthorized || challengeOf(r) != want {
		t.Fatalf("status %d, challenge %q; want 401 with %q", r.status, challengeOf(r), want)
	}
}

func TestOAuthTokenListsReports(t *testing.T) {
	e := oauthEnv(t)
	if ids := reportIDs(t, e.listReports(t, e.issuer.token(subject, nil))); len(ids) != 3 {
		t.Fatalf("ids %v", ids)
	}
}

func TestWrongIssuer401(t *testing.T) {
	e := oauthEnv(t)
	wantUnauthorized(t, e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["iss"] = "https://other.example" })))
}

func TestExpired401(t *testing.T) {
	e := oauthEnv(t)
	now := e.clock.Now().Unix()
	wantUnauthorized(t, e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["exp"] = now - 61 })))
	// Within the 60 s skew the token still holds.
	reportIDs(t, e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["exp"] = now - 30 })))
}

// TestOAuthTokenChecks: each rule webhooks-mcp enforces refuses its token with 401.
func TestOAuthTokenChecks(t *testing.T) {
	e := oauthEnv(t)
	now := e.clock.Now().Unix()
	cases := map[string]func(h, c map[string]any){
		"alg HS256":         func(h, _ map[string]any) { h["alg"] = "HS256" },
		"typ JWT":           func(h, _ map[string]any) { h["typ"] = "JWT" },
		"no typ":            func(h, _ map[string]any) { h["typ"] = nil },
		"no kid":            func(h, _ map[string]any) { h["kid"] = nil },
		"crit header":       func(h, _ map[string]any) { h["crit"] = []string{"exp"} },
		"wrong audience":    func(_, c map[string]any) { c["aud"] = "https://other.example/mcp" },
		"no audience":       func(_, c map[string]any) { c["aud"] = nil },
		"no exp":            func(_, c map[string]any) { c["exp"] = nil },
		"exp as a string":   func(_, c map[string]any) { c["exp"] = "9999999999" },
		"nbf in the future": func(_, c map[string]any) { c["nbf"] = now + 120 },
		"iat in the future": func(_, c map[string]any) { c["iat"] = now + 120 },
		"no subject":        func(_, c map[string]any) { c["sub"] = nil },
		"unknown kid":       func(h, _ map[string]any) { h["kid"] = "nope" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			wantUnauthorized(t, e.listReports(t, e.issuer.token(subject, edit)))
		})
	}
	t.Run("signature", func(t *testing.T) {
		tok := e.issuer.token(subject, nil)
		other := e.issuer.token(subject, func(_, c map[string]any) { c["sub"] = "someone-else" })
		forged := strings.Join(append(strings.Split(other, ".")[:2], strings.Split(tok, ".")[2]), ".")
		wantUnauthorized(t, e.listReports(t, forged))
	})
	t.Run("typ application/at+jwt", func(t *testing.T) {
		reportIDs(t, e.listReports(t, e.issuer.token(subject, func(h, _ map[string]any) { h["typ"] = "application/at+jwt" })))
	})
}

func TestMissingScope403(t *testing.T) {
	e := oauthEnv(t)
	want := `Bearer error="insufficient_scope", scope="ref groups", resource_metadata="https://ref.example/.well-known/oauth-protected-resource/mcp"`
	for name, scp := range map[string][]string{
		"no required scope":          {GroupsScope, "reports.read"},
		"no groups scope":            {tenant, "reports.read"},
		"no scope roles.yaml grants": {tenant, GroupsScope, "offline_access"},
	} {
		r := e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["scp"] = scp }))
		if r.status != http.StatusForbidden || challengeOf(r) != want {
			t.Errorf("%s: status %d, challenge %q", name, r.status, challengeOf(r))
		}
	}
	// scope, space-separated, stands in for scp.
	reportIDs(t, e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) {
		c["scp"], c["scope"] = nil, tenant+" groups reports.read"
	})))
}

// TestOAuthScopeNarrowsGroups: the token's scopes narrow the roles its groups grant.
func TestOAuthScopeNarrowsGroups(t *testing.T) {
	e := oauthEnv(t)
	tok := e.issuer.token(subject, func(_, c map[string]any) {
		c["scp"], c["groups"] = []string{tenant, GroupsScope, "users.read"}, []string{tenant + "-admin"}
	})
	if r := e.listReports(t, tok); !r.isError || !strings.HasPrefix(r.text, "permission_denied") {
		t.Fatalf("got %+v", r)
	}
	// Groups of another tenant, or naming no role, grant nothing: the holder is refused.
	tok = e.issuer.token(subject, func(_, c map[string]any) { c["groups"] = []string{"other-reader", tenant + "-nope", "reader"} })
	if r := e.listReports(t, tok); r.status != http.StatusForbidden {
		t.Fatalf("got %+v", r)
	}
}

// TestUnlinkedSubjectRefused: a valid token whose subject has no enabled user here is refused.
func TestUnlinkedSubjectRefused(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true, accounts: identity.ExistingAccounts})
	e.ssoUser(t, "sso-reader", subject)
	if r := e.listReports(t, e.issuer.token("subject-unknown", nil)); r.status != http.StatusForbidden {
		t.Fatalf("status %d, want 403", r.status)
	}
	if _, err := e.db.Writer().Exec(`UPDATE users SET disabled = TRUE`); err != nil {
		t.Fatal(err)
	}
	if r := e.listReports(t, e.issuer.token(subject, nil)); r.status != http.StatusForbidden {
		t.Fatalf("disabled user: status %d, want 403", r.status)
	}
}

func TestUnknownKidRefetchesOnce(t *testing.T) {
	e := oauthEnv(t)
	reportIDs(t, e.listReports(t, e.issuer.token(subject, nil)))
	if n := e.issuer.count("/jwks"); n != 1 {
		t.Fatalf("%d key fetches, want 1", n)
	}
	// A key rotated in after the fetch: one refetch once 60 s have passed since the last.
	e.issuer.addKey("k2")
	k2 := func(h, _ map[string]any) { h["kid"] = "k2" }
	wantUnauthorized(t, e.listReports(t, e.issuer.token(subject, k2)))
	if n := e.issuer.count("/jwks"); n != 1 {
		t.Fatalf("refetched within 60 s: %d key fetches", n)
	}
	e.clock.Advance(61 * time.Second)
	reportIDs(t, e.listReports(t, e.issuer.token(subject, k2)))
	if n := e.issuer.count("/jwks"); n != 2 {
		t.Fatalf("%d key fetches, want 2", n)
	}
	// Unknown kids, however many, cause no further fetch within the next 60 s.
	for range 5 {
		r := e.listReports(t, e.issuer.token(subject, func(h, _ map[string]any) { h["kid"] = "k3" }))
		if r.status != http.StatusUnauthorized {
			t.Fatalf("status %d", r.status)
		}
	}
	if n := e.issuer.count("/jwks"); n != 2 {
		t.Fatalf("%d key fetches, want 2", n)
	}
}

func TestIssuerDownWithStaleKeys503(t *testing.T) {
	e := oauthEnv(t)
	reportIDs(t, e.listReports(t, e.issuer.token(subject, nil)))
	e.issuer.setDown(true)
	// Keys fetched within the hour keep working while the issuer is down.
	e.clock.Advance(59 * time.Minute)
	reportIDs(t, e.listReports(t, e.issuer.token(subject, nil)))
	// Past the hour the refetch fails and the old keys are never used.
	e.clock.Advance(2 * time.Minute)
	r := e.listReports(t, e.issuer.token(subject, nil))
	if r.status != http.StatusServiceUnavailable || challengeOf(r) != "" {
		t.Fatalf("status %d, challenge %q; want 503 without a challenge", r.status, challengeOf(r))
	}
	e.issuer.setDown(false)
	e.clock.Advance(61 * time.Second)
	reportIDs(t, e.listReports(t, e.issuer.token(subject, nil)))
}

// TestRemovedGroupDeniedWithinCacheWindow: roles from userinfo are cached for five minutes, no longer.
func TestRemovedGroupDeniedWithinCacheWindow(t *testing.T) {
	e := oauthEnv(t)
	e.issuer.setGroups(subject, tenant+"-reader")
	reportIDs(t, e.listReports(t, e.issuer.token(subject, viaUserinfo)))
	if n := e.issuer.count("/userinfo"); n == 0 {
		t.Fatal("roles were not read from userinfo")
	}
	e.issuer.setGroups(subject)
	e.clock.Advance(4 * time.Minute)
	before := e.issuer.count("/userinfo")
	reportIDs(t, e.listReports(t, e.issuer.token(subject, viaUserinfo)))
	if n := e.issuer.count("/userinfo"); n != before {
		t.Fatalf("userinfo read again within the cache window: %d, then %d", before, n)
	}
	e.clock.Advance(61 * time.Second)
	if r := e.listReports(t, e.issuer.token(subject, viaUserinfo)); r.status != http.StatusForbidden {
		t.Fatalf("five minutes after the group was removed: %+v", r)
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	e := oauthEnv(t)
	res, err := http.Get(e.mcp.URL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.Resource != resource || !slices.Equal(m.AuthorizationServers, []string{e.issuer.URL()}) ||
		!slices.Equal(m.ScopesSupported, []string{tenant, GroupsScope, "reports.read", "reports.write", "users.manage", "users.read"}) {
		t.Fatalf("metadata %+v", m)
	}
	// Without credentials, the challenge points at it.
	r := e.listReports(t, "")
	if r.status != http.StatusUnauthorized ||
		challengeOf(r) != `Bearer resource_metadata="https://ref.example/.well-known/oauth-protected-resource/mcp"` {
		t.Fatalf("status %d, challenge %q", r.status, challengeOf(r))
	}
}

// TestOAuthOnlyByDefault: with OAuth on, a personal access token is refused unless the tenant opts in.
func TestOAuthOnlyByDefault(t *testing.T) {
	e := oauthEnv(t)
	token, _ := e.pat(t, e.localUser(t, "local-reader", "reader"), "reports.read")
	if r := e.listReports(t, token); r.status != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", r.status)
	}
	both := newEnv(t, envOptions{oauth: true, acceptPATs: true})
	token, _ = both.pat(t, both.localUser(t, "local-reader", "reader"), "reports.read")
	reportIDs(t, both.listReports(t, token))
}

// authenticate asks the verifier alone, as the guard and the chain do.
func (e *env) authenticate(token string) error {
	_, _, err := e.oauth.Authenticate(context.Background(), http.Header{"Authorization": {"Bearer " + token}})
	return err
}

// TestKnownKidServedDuringARefetch: a refetch held open by the issuer delays no token whose key is held.
func TestKnownKidServedDuringARefetch(t *testing.T) {
	e := oauthEnv(t)
	if err := e.authenticate(e.issuer.token(subject, nil)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(61 * time.Second)
	release := e.issuer.hold("/jwks")
	defer release()
	done := make(chan error, 1)
	go func() { done <- e.authenticate(e.issuer.token(subject, func(h, _ map[string]any) { h["kid"] = "k9" })) }()
	e.issuer.waitFor(t, "/jwks", 2)
	start := time.Now()
	if err := e.authenticate(e.issuer.token(subject, nil)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("a known kid waited %v behind the refetch", d)
	}
	release()
	if err := <-done; !errors.Is(err, errInvalidToken) {
		t.Fatalf("unknown kid: %v", err)
	}
}

// TestConcurrentUnknownKidsShareOneFetch: unknown kids arriving together cause one refetch.
func TestConcurrentUnknownKidsShareOneFetch(t *testing.T) {
	e := oauthEnv(t)
	if err := e.authenticate(e.issuer.token(subject, nil)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(61 * time.Second)
	release := e.issuer.hold("/jwks")
	defer release()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { _ = e.authenticate(e.issuer.token(subject, func(h, _ map[string]any) { h["kid"] = "k9" })) })
	}
	e.issuer.waitFor(t, "/jwks", 2)
	time.Sleep(50 * time.Millisecond)
	release()
	wg.Wait()
	if d, k := e.issuer.count(discoveryPath), e.issuer.count("/jwks"); d != 2 || k != 2 {
		t.Fatalf("%d discovery and %d key fetches, want 2 each", d, k)
	}
}

// TestConcurrentUserinfoSharesOneFetch: one subject's first calls share one userinfo request.
func TestConcurrentUserinfoSharesOneFetch(t *testing.T) {
	e := oauthEnv(t)
	e.issuer.setGroups(subject, tenant+"-reader")
	if err := e.authenticate(e.issuer.token("someone-else", nil)); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("priming the keys: %v", err)
	}
	before := e.issuer.count("/userinfo")
	release := e.issuer.hold("/userinfo")
	defer release()
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := range errs {
		wg.Go(func() { errs[i] = e.authenticate(e.issuer.token(subject, viaUserinfo)) })
	}
	e.issuer.waitFor(t, "/userinfo", before+1)
	time.Sleep(50 * time.Millisecond)
	release()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := e.issuer.count("/userinfo") - before; n != 1 {
		t.Fatalf("%d userinfo requests, want 1", n)
	}
}

func userCount(t *testing.T, e *env) int {
	t.Helper()
	var n int
	if err := e.db.Reader().QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func named(name string) func(_, c map[string]any) {
	return func(_, c map[string]any) { c["preferred_username"] = name }
}

// TestProvisionOnFirstUse: by default a verified subject without an account gets one, named by
// preferred_username, linked to (issuer, subject), with roles from the issuer only.
func TestProvisionOnFirstUse(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true})
	reportIDs(t, e.listReports(t, e.issuer.token("sub-new", named("newbie"))))
	var id, username string
	if err := e.db.Reader().QueryRow(`SELECT u.id, u.username FROM users u JOIN identities i ON i.user_id = u.id
		WHERE i.issuer = $1 AND i.subject = 'sub-new'`, e.issuer.URL()).Scan(&id, &username); err != nil || username != "newbie" {
		t.Fatalf("provisioned user %q, %v", username, err)
	}
	reportIDs(t, e.listReports(t, e.issuer.token("sub-new", named("newbie"))))
	if n := userCount(t, e); n != 1 {
		t.Fatalf("%d users, want 1", n)
	}
	// preferred_username from userinfo when the token lacks it.
	e.issuer.setUserinfo("sub-2", "second", 0)
	reportIDs(t, e.listReports(t, e.issuer.token("sub-2", withOpenID)))
	if n := userCount(t, e); n != 2 {
		t.Fatalf("%d users, want 2", n)
	}
}

func TestProvisionRefusesWithoutAUsableName(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true})
	e.localUser(t, "taken-name", "reader")
	for name, tok := range map[string]string{
		"no preferred_username": e.issuer.token("sub-a", nil),
		"a local username":      e.issuer.token("sub-b", named("TAKEN-NAME")),
		"an inner space":        e.issuer.token("sub-c", named("a name")),
		"a trailing space":      e.issuer.token("sub-d", named("taken-name ")),
		"a slash":               e.issuer.token("sub-e", named("a/b")),
		"a non-ASCII letter":    e.issuer.token("sub-f", named("zoë")),
		"a Kelvin sign":         e.issuer.token("sub-g", named("\u212Aay")),
		"a dotted capital I":    e.issuer.token("sub-h", named("\u0130ana")),
	} {
		if r := e.listReports(t, tok); r.status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, r.status)
		}
	}
	if n := userCount(t, e); n != 1 {
		t.Fatalf("%d users, want only the local one", n)
	}
}

func TestProvisionOnConcurrentFirstUseCreatesOneUser(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true})
	tok := e.issuer.token("sub-race", named("racer"))
	if err := e.authenticate(e.issuer.token("sub-prime", nil)); err == nil {
		t.Fatal("priming: a subject without a name was provisioned")
	}
	var wg sync.WaitGroup
	errs := make([]error, 12)
	for i := range errs {
		wg.Go(func() { errs[i] = e.authenticate(tok) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := userCount(t, e); n != 1 {
		t.Fatalf("%d users, want 1", n)
	}
}

// TestDisabledUserRefusedInBothModes: a disabled holder is refused and never re-enabled or duplicated.
func TestDisabledUserRefusedInBothModes(t *testing.T) {
	for _, accounts := range []identity.ExternalAccounts{identity.ProvisionAccounts, identity.ExistingAccounts} {
		e := newEnv(t, envOptions{oauth: true, accounts: accounts})
		id := e.ssoUser(t, "off", subject)
		if _, err := e.db.Writer().Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		if r := e.listReports(t, e.issuer.token(subject, named("off"))); r.status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", accounts, r.status)
		}
		var disabled bool
		if err := e.db.Reader().QueryRow(`SELECT disabled FROM users WHERE id = $1`, id).Scan(&disabled); err != nil || !disabled || userCount(t, e) != 1 {
			t.Errorf("%s: disabled %t, users %d, err %v", accounts, disabled, userCount(t, e), err)
		}
	}
}

// TestExistingAccountsOnly: with existing, an unknown subject is refused until an operator links it.
func TestExistingAccountsOnly(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true, accounts: identity.ExistingAccounts})
	tok := e.issuer.token("sub-later", named("later"))
	if r := e.listReports(t, tok); r.status != http.StatusForbidden || userCount(t, e) != 0 {
		t.Fatalf("status %d, users %d", r.status, userCount(t, e))
	}
	admin := useradmin.New(e.db, e.roles, nil)
	if _, err := admin.CreateExternalUser(context.Background(), useradmin.HostOperator, "later", e.issuer.URL(), "sub-later"); err != nil {
		t.Fatal(err)
	}
	reportIDs(t, e.listReports(t, tok))
}

// TestOtherIssuerNeverProvisions: only the configured issuer's subjects become users.
func TestOtherIssuerNeverProvisions(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true})
	r := e.listReports(t, e.issuer.token("sub-x", func(h, c map[string]any) {
		c["iss"], c["preferred_username"] = "https://other.example", "outsider"
	}))
	if r.status != http.StatusUnauthorized || userCount(t, e) != 0 {
		t.Fatalf("status %d, users %d", r.status, userCount(t, e))
	}
}

// TestUserinfoRefusalIs401AndOutageIs503: a per-token refusal is the token's fault; an issuer failure is not.
func TestUserinfoRefusalIs401AndOutageIs503(t *testing.T) {
	e := oauthEnv(t)
	e.issuer.setUserinfo(subject, "", http.StatusUnauthorized)
	if r := e.listReports(t, e.issuer.token(subject, viaUserinfo)); r.status != http.StatusUnauthorized {
		t.Fatalf("userinfo 401: status %d, want 401", r.status)
	}
	e.issuer.setUserinfo(subject, "", http.StatusBadGateway)
	if r := e.listReports(t, e.issuer.token(subject, viaUserinfo)); r.status != http.StatusServiceUnavailable {
		t.Fatalf("userinfo 502: status %d, want 503", r.status)
	}
}

// TestMalformedScpRefused: scp that is not a list of strings refuses the token rather than falling back.
func TestMalformedScpRefused(t *testing.T) {
	e := oauthEnv(t)
	tok := e.issuer.token(subject, func(_, c map[string]any) { c["scp"], c["scope"] = tenant+" reports.read", tenant+" reports.read" })
	wantUnauthorized(t, e.listReports(t, tok))
}

// TestStoreFailureIs503: a database failure is no verdict on the token.
func TestStoreFailureIs503(t *testing.T) {
	e := oauthEnv(t)
	tok := e.issuer.token(subject, nil)
	reportIDs(t, e.listReports(t, tok))
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	if r := e.listReports(t, tok); r.status != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", r.status)
	}
}

// panicky panics on the first request to path, then passes requests to base.
type panicky struct {
	base  http.RoundTripper
	path  string
	armed atomic.Bool
}

func (p *panicky) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == p.path && p.armed.CompareAndSwap(true, false) {
		panic("transport panic")
	}
	return p.base.RoundTrip(r)
}

// panickyVerifier is e's verifier with a transport that panics once on path.
func panickyVerifier(t *testing.T, e *env, path string, log *slog.Logger) *OAuthVerifier {
	t.Helper()
	client := e.issuer.srv.Client()
	tr := &panicky{base: client.Transport, path: path}
	tr.armed.Store(true)
	client.Transport = tr
	v, err := NewOAuthVerifier(OAuthConfig{
		Issuer: e.issuer.URL(), Resource: resource, RequiredScope: tenant, GroupPrefix: tenant + "-",
		Roles: e.roles, DB: e.db, Client: client, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	v.now = e.clock.Now
	return v
}

func authWith(v *OAuthVerifier, token string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("panicked")
		}
	}()
	_, _, err = v.Authenticate(context.Background(), http.Header{"Authorization": {"Bearer " + token}})
	return err
}

// TestPanickingUserinfoFetchReleasesTheSubject: a panic in the fetch leaves no subject stuck.
func TestPanickingUserinfoFetchReleasesTheSubject(t *testing.T) {
	e := oauthEnv(t)
	e.issuer.setGroups(subject, tenant+"-reader")
	v := panickyVerifier(t, e, "/userinfo", nil)
	tok := e.issuer.token(subject, viaUserinfo)
	done := make(chan error, 1)
	go func() { done <- authWith(v, tok) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the panicking fetch succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the panicking fetch never returned")
	}
	if err := authWith(v, tok); err != nil {
		t.Fatalf("after the panic: %v", err)
	}
}

// TestPanickingKeyFetchReleasesTheKeys: a panic in the key fetch is a failed fetch, not a stuck one.
func TestPanickingKeyFetchReleasesTheKeys(t *testing.T) {
	e := oauthEnv(t)
	var logs syncBuffer
	v := panickyVerifier(t, e, "/jwks", slog.New(slog.NewJSONHandler(&logs, nil)))
	tok := e.issuer.token(subject, nil)
	if err := authWith(v, tok); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("first fetch panicked: err %v, want ErrIssuerUnavailable", err)
	}
	line := logs.String()
	if !strings.Contains(line, `"msg":"mcp: key fetch panicked"`) || !strings.Contains(line, `"panic":"string: transport panic"`) {
		t.Fatalf("no log line for the panic: %q", line)
	}
	if strings.Contains(line, strings.Split(tok, ".")[2]) {
		t.Fatal("the log line carries the token")
	}
	e.clock.Advance(61 * time.Second)
	if err := authWith(v, tok); err != nil {
		t.Fatalf("after the panic: %v", err)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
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

// TestProvisionNeedsARoleGroup: a verified subject holding none of this tenant's role groups gets no account and
// nothing is written, whether its groups are another tenant's, unknown roles or none; the issuer is told nothing more.
func TestProvisionNeedsARoleGroup(t *testing.T) {
	e := newEnv(t, envOptions{oauth: true})
	for name, groups := range map[string]any{
		"another tenant's group": []string{"other-reader", "reader"},
		"an unknown role":        []string{tenant + "-nobody"},
		"no group":               []string{},
	} {
		r := e.listReports(t, e.issuer.token("sub-"+strings.ReplaceAll(name, " ", "-"), func(_, c map[string]any) {
			c["groups"], c["preferred_username"] = groups, "p"+strconv.Itoa(len(name))
		}))
		if r.status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, r.status)
		}
	}
	// Groups from userinfo are held to the same rule.
	e.issuer.setGroups("sub-info", "other-admin")
	if r := e.listReports(t, e.issuer.token("sub-info", func(h, c map[string]any) { viaUserinfo(h, c); c["preferred_username"] = "info" })); r.status != http.StatusForbidden {
		t.Errorf("userinfo groups: status %d, want 403", r.status)
	}
	var identities, roles int
	if err := e.db.Reader().QueryRow(`SELECT (SELECT count(*) FROM identities), (SELECT count(*) FROM directory_roles)`).Scan(&identities, &roles); err != nil {
		t.Fatal(err)
	}
	if n := userCount(t, e); n != 0 || identities != 0 || roles != 0 {
		t.Fatalf("refusals wrote %d users, %d identities, %d directory roles", n, identities, roles)
	}
	reportIDs(t, e.listReports(t, e.issuer.token("sub-ok", named("member"))))
	if n := userCount(t, e); n != 1 {
		t.Fatalf("%d users after a member's first use, want 1", n)
	}
}

// TestWithoutOpenIDGroupsComeFromTheTokenOnly: a client without openid (an MCP client at Authelia) cannot use
// userinfo, so it is never asked; a token without the groups claim holds no role, and a person no user holds yet
// and whose token names nobody is refused, nothing written.
func TestWithoutOpenIDGroupsComeFromTheTokenOnly(t *testing.T) {
	e := oauthEnv(t)
	e.issuer.setGroups(subject, tenant+"-reader")
	e.issuer.setUserinfo("sub-new", "newbie", 0)
	noGroups := func(_, c map[string]any) { c["groups"] = nil }
	if r := e.listReports(t, e.issuer.token(subject, noGroups)); r.status != http.StatusForbidden {
		t.Fatalf("a token without groups: %+v", r)
	}
	if r := e.listReports(t, e.issuer.token("sub-new", nil)); r.status != http.StatusForbidden {
		t.Fatalf("an unnamed first use: status %d, want 403", r.status)
	}
	if n := e.issuer.count("/userinfo"); n != 0 {
		t.Fatalf("userinfo asked %d times for tokens without openid", n)
	}
	if n := userCount(t, e); n != 1 {
		t.Fatalf("%d users, want the linked one only", n)
	}
	reportIDs(t, e.listReports(t, e.issuer.token("sub-named", named("named"))))
}

// TestNoAccountNamesTheRemedy: a refused identity is told how to get an account, the same words whatever the cause,
// so the answer says nothing about whether this subject is known.
func TestNoAccountNamesTheRemedy(t *testing.T) {
	e := oauthEnv(t)
	disabled := e.ssoUser(t, "off", "sub-off")
	if _, err := e.db.Writer().Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, disabled); err != nil {
		t.Fatal(err)
	}
	var bodies []string
	for _, tok := range []string{
		e.issuer.token("sub-unnamed", nil),
		e.issuer.token("sub-off", named("off")),
		e.issuer.token(subject, func(_, c map[string]any) { c["groups"] = []string{"other-reader"} }),
	} {
		r := e.listReports(t, tok)
		if r.status != http.StatusForbidden {
			t.Fatalf("status %d, want 403", r.status)
		}
		bodies = append(bodies, r.text)
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("the refusals differ: %q", bodies)
	}
	for _, want := range []string{"sign in once through the web app", "ask an operator"} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("refusal %q does not say %q", bodies[0], want)
		}
	}
}

// TestHolderInNoRoleGroupLosesRecordedRoles: on MCP too, a holder whose token's groups give no role is refused and
// the roles their last web sign-in recorded are cleared, so their sessions and access tokens lose them.
func TestHolderInNoRoleGroupLosesRecordedRoles(t *testing.T) {
	e := oauthEnv(t)
	var id string
	if err := e.db.Reader().QueryRow(`SELECT user_id FROM identities WHERE subject = $1`, subject).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Writer().Exec(`INSERT INTO directory_roles (user_id, role) VALUES ($1, 'reader')`, id); err != nil {
		t.Fatal(err)
	}
	if r := e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["groups"] = []string{"other-reader"} })); r.status != http.StatusForbidden {
		t.Fatalf("status %d, want 403", r.status)
	}
	var n int
	if err := e.db.Reader().QueryRow(`SELECT count(*) FROM directory_roles WHERE user_id = $1`, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d recorded roles left, %v", n, err)
	}
}

// TestAnAbsentGroupsClaimIsUnknown: a token granted groups but carrying no groups claim (or null) is refused and
// changes no recorded role; a present claim, even empty, decides, and an empty one clears them.
func TestAnAbsentGroupsClaimIsUnknown(t *testing.T) {
	e := oauthEnv(t)
	var id string
	if err := e.db.Reader().QueryRow(`SELECT user_id FROM identities WHERE subject = $1`, subject).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Writer().Exec(`INSERT INTO directory_roles (user_id, role) VALUES ($1, 'reader')`, id); err != nil {
		t.Fatal(err)
	}
	recorded := func() int {
		var n int
		if err := e.db.Reader().QueryRow(`SELECT count(*) FROM directory_roles WHERE user_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, edit := range map[string]func(_, c map[string]any){
		"absent": func(_, c map[string]any) { delete(c, "groups") },
		"null":   func(_, c map[string]any) { c["groups"] = json.RawMessage("null") },
	} {
		// The scope was granted: insufficient_scope would only send the client to authorize again, in a loop.
		r := e.listReports(t, e.issuer.token(subject, edit))
		if r.status != http.StatusForbidden || challengeOf(r) != "" || !strings.Contains(r.text, "sign in once") {
			t.Fatalf("%s: status %d, challenge %q, body %q; want the no-access 403", name, r.status, challengeOf(r), r.text)
		}
		if n := recorded(); n != 1 {
			t.Fatalf("%s: %d recorded roles, want the 1 from before", name, n)
		}
		if err := e.authenticate(e.issuer.token(subject, edit)); !errors.Is(err, ErrNoGroups) || !errors.Is(err, ErrNoAccount) {
			t.Fatalf("%s: err %v, want ErrNoGroups, answered as ErrNoAccount", name, err)
		}
	}
	if r := e.listReports(t, e.issuer.token(subject, func(_, c map[string]any) { c["groups"] = []string{} })); r.status != http.StatusForbidden {
		t.Fatalf("an empty claim: status %d, want 403", r.status)
	}
	if n := recorded(); n != 0 {
		t.Fatalf("an empty claim left %d recorded roles", n)
	}
}

type refusing struct{ err error }

func (r refusing) Authenticate(context.Context, http.Header) (principal.Principal, bool, error) {
	return principal.Principal{}, false, r.err
}

// TestAbsentGroupsAreLoggedApart: a token with no groups claim gets the no-account answer, but its log line names its
// own reason, so an operator can tell a client that was not granted groups from a person with no account.
func TestAbsentGroupsAreLoggedApart(t *testing.T) {
	for want, err := range map[string]error{"no_groups": ErrNoGroups, "no_account": ErrNoAccount} {
		var logs syncBuffer
		g := Guard{Authenticators: []rpc.Authenticator{refusing{err}}, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		g.Handler(http.NotFoundHandler()).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "sign in once") {
			t.Fatalf("%s: status %d, body %q; want the no-account 403", want, rec.Code, rec.Body.String())
		}
		if !strings.Contains(logs.String(), `"reason":"`+want+`"`) {
			t.Fatalf("log %q, want reason %s", logs.String(), want)
		}
	}
}
