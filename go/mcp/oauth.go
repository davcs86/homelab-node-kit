package mcp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// Limits of the OAuth resource server; webhooks-mcp runs with the same ones against Authelia.
const (
	clockSkew        = 60 * time.Second
	keysMaxAge       = time.Hour
	refetchMin       = 60 * time.Second
	fetchTimeout     = 5 * time.Second
	maxIssuerBody    = 64 << 10
	rolesCacheTTL    = 5 * time.Minute
	maxRolesCached   = 1024
	minRSAKeyBits    = 2048
	metadataPrefix   = "/.well-known/oauth-protected-resource"
	resourcePath     = "/mcp"
	discoveryPath    = "/.well-known/openid-configuration"
	maxTokenBytes    = 16 << 10
	accessTokenTyp   = "at+jwt"
	accessTokenMedia = "application/at+jwt"
)

// GroupsScope must be among a token's scopes: an MCP client has no userinfo, so its groups come in the token only.
const GroupsScope = "groups"

var (
	// ErrInsufficientScope refuses a valid token without the required scope or any scope roles.yaml declares.
	ErrInsufficientScope = errors.New("mcp: the token lacks a required scope")
	// ErrIssuerUnavailable means a key was needed and no key set fetched within the last hour is held.
	ErrIssuerUnavailable = errors.New("mcp: the issuer cannot be reached")
	// ErrNoAccount refuses a valid token whose subject has, and may not be given, no enabled user here.
	ErrNoAccount = errors.New("mcp: no enabled user has this identity")
	// ErrNoGroups is ErrNoAccount for a token that carries no groups claim: answered alike, logged apart.
	ErrNoGroups = fmt.Errorf("%w: the token carries no groups", ErrNoAccount)
	// ErrUnavailable means a store the check needs failed; it says nothing about the credential.
	ErrUnavailable = errors.New("mcp: the credential cannot be checked now")

	errInvalidToken = errors.New("mcp: invalid access token")
	errFetch        = errors.New("mcp: issuer fetch failed")
)

// OAuthConfig configures an OAuthVerifier.
type OAuthConfig struct {
	// Issuer is the authorization server, https with no trailing slash, query or fragment; tokens carry it as iss.
	Issuer string
	// Resource is the MCP endpoint's URL, https with path /mcp; tokens carry it as aud.
	Resource string
	// RequiredScope must be among the token's scopes.
	RequiredScope string
	// GroupPrefix starts each directory group that grants a role: group <GroupPrefix><role>.
	GroupPrefix string
	// Roles gives the role names a group may grant and the scopes a token may narrow to.
	Roles acl.RoleSet
	// DB holds the users; a token's subject must be linked to an enabled one through identities.
	DB *store.DB
	// Client fetches from the issuer; nil means a client that follows no redirect.
	Client *http.Client
	// Accounts decides what becomes of a subject no user holds; empty means provision.
	Accounts identity.ExternalAccounts
	// Log receives the audit line of a provisioned user and a key fetch's panic; nil discards them.
	Log *slog.Logger
}

// OAuthVerifier authenticates OAuth access tokens issued for the MCP endpoint (an rpc.Authenticator).
type OAuthVerifier struct {
	cfg    OAuthConfig
	client *http.Client
	now    func() time.Time

	admin *useradmin.Admin

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	userinfo    string
	fetched     time.Time
	lastAttempt time.Time
	keyFetch    chan struct{} // closed when the fetch in flight ends; nil when none is

	infoMu    sync.Mutex
	infos     map[string]cachedInfo
	infoCalls map[string]*infoCall
}

// cachedInfo is what userinfo said about a subject.
type cachedInfo struct {
	groups   []string
	username string
	fetched  time.Time
}

// infoCall is a userinfo fetch in flight that callers for the same subject wait on.
type infoCall struct {
	done chan struct{}
	info cachedInfo
	err  error
}

var _ rpc.Authenticator = (*OAuthVerifier)(nil)

// NewOAuthVerifier checks cfg and returns the verifier; an error names the setting at fault.
func NewOAuthVerifier(cfg OAuthConfig) (*OAuthVerifier, error) {
	if err := checkIssuer(cfg.Issuer); err != nil {
		return nil, err
	}
	if err := checkResource(cfg.Resource); err != nil {
		return nil, err
	}
	switch {
	case cfg.RequiredScope == "":
		return nil, errors.New("mcp: OAuth needs a required scope")
	case cfg.DB == nil:
		return nil, errors.New("mcp: OAuth needs the database")
	}
	accounts, err := identity.ParseExternalAccounts(string(cfg.Accounts))
	if err != nil {
		return nil, fmt.Errorf("mcp: OAuthConfig.Accounts %w", err)
	}
	cfg.Accounts = accounts
	client := cfg.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &OAuthVerifier{
		cfg: cfg, client: client, now: time.Now, admin: useradmin.New(cfg.DB, cfg.Roles, cfg.Log),
		infos: map[string]cachedInfo{}, infoCalls: map[string]*infoCall{},
	}, nil
}

// loopbackHTTP is plain http to a loopback host as written: the same rule as @hom3lab/node-kit-server's, and
// testdata/issuers.json holds both to it.
var loopbackHTTP = regexp.MustCompile(`^http://(localhost|127(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}|\[::1\])(:[0-9]{1,5})?(/|$)`)

func checkIssuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		u = &url.URL{}
	}
	port, perr := strconv.Atoi(u.Port())
	if err != nil || !(strings.HasPrefix(raw, "https://") || loopbackHTTP.MatchString(raw)) || u.Host == "" ||
		u.User != nil || strings.HasSuffix(raw, "/") || strings.ContainsAny(raw, `?#@\%`) ||
		u.Port() != "" && (perr != nil || port > 65535) {
		return errors.New("config: MCP_OAUTH_ISSUER must be an https URL, or plain http to localhost, 127.x.y.z or [::1], " +
			"with no user, trailing slash, query or fragment")
	}
	return nil
}

func checkResource(raw string) error {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != resourcePath ||
		strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return errors.New("config: MCP_OAUTH_RESOURCE must be the https URL of the MCP endpoint, with path /mcp")
	}
	return nil
}

// MetadataURL is where the protected-resource metadata (RFC 9728) of Resource is served.
func (v *OAuthVerifier) MetadataURL() string {
	u, _ := url.Parse(v.cfg.Resource)
	return u.Scheme + "://" + u.Host + metadataPrefix + u.Path
}

// RequiredScopes are the scopes every token must carry: the tenant's and GroupsScope.
func (v *OAuthVerifier) RequiredScopes() []string { return []string{v.cfg.RequiredScope, GroupsScope} }

// MetadataHandler serves the protected-resource metadata.
func (v *OAuthVerifier) MetadataHandler() http.Handler {
	scopes := []string{v.cfg.RequiredScope, GroupsScope}
	for name, perms := range v.cfg.Roles.Scopes() {
		if len(perms) > 0 && !slices.Contains(scopes[:2], name) {
			scopes = append(scopes, name)
		}
	}
	slices.Sort(scopes[2:])
	body, _ := json.Marshal(map[string]any{
		"resource":                 v.cfg.Resource,
		"authorization_servers":    []string{v.cfg.Issuer},
		"scopes_supported":         scopes,
		"bearer_methods_supported": []string{"header"},
	})
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

// Authenticate verifies a bearer JWT. ok is false for no Authorization header or a bearer value that is
// not a JWT, which another authenticator may handle.
func (v *OAuthVerifier) Authenticate(ctx context.Context, h http.Header) (principal.Principal, bool, error) {
	token, ok, err := bearer(h)
	if err != nil || !ok || strings.Count(token, ".") != 2 {
		return principal.Principal{}, false, err
	}
	c, err := v.verify(ctx, token)
	if err != nil {
		return principal.Principal{}, false, err
	}
	if !slices.Contains(c.scopes, v.cfg.RequiredScope) || !slices.Contains(c.scopes, GroupsScope) {
		return principal.Principal{}, false, ErrInsufficientScope
	}
	var scopes []string
	for _, s := range c.scopes {
		if v.cfg.Roles.HasScope(s) && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	// A principal without scopes would hold every permission of its roles.
	if len(scopes) == 0 {
		return principal.Principal{}, false, ErrInsufficientScope
	}
	// Userinfo answers only a token granted openid; without it, the token's groups are all there are.
	openID := slices.Contains(c.scopes, "openid")
	groups := c.groups
	var info *cachedInfo
	if !c.hasGroups && openID {
		got, err := v.userInfo(ctx, c.sub, token)
		if err != nil {
			return principal.Principal{}, false, err
		}
		info, groups = &got, got.groups
	}
	// No groups claim is "unknown", not "none": refused, recording nothing. Not insufficient_scope: the scope was
	// granted, and that answer would send the client to authorize again in a loop.
	if groups == nil {
		return principal.Principal{}, false, ErrNoGroups
	}
	userID, username, err := v.account(ctx, c, groups, info, openID, token)
	if err != nil {
		return principal.Principal{}, false, err
	}
	return principal.Principal{Kind: principal.User, UserID: userID, Username: username,
		Roles: v.cfg.Roles.GroupRoles(v.cfg.GroupPrefix, groups), Scopes: scopes}, true, nil
}

// bearer returns the token of the one Authorization header; ok is false without one or for another scheme.
func bearer(h http.Header) (string, bool, error) {
	v := h.Values("Authorization")
	switch {
	case len(v) == 0:
		return "", false, nil
	case len(v) > 1:
		return "", false, errInvalidToken
	}
	const scheme = "bearer "
	if len(v[0]) < len(scheme) || !strings.EqualFold(v[0][:len(scheme)], scheme) {
		return "", false, nil
	}
	token := v[0][len(scheme):]
	if token == "" || len(token) > maxTokenBytes || strings.ContainsAny(token, " \t\r\n") {
		return "", false, errInvalidToken
	}
	return token, true, nil
}

// account returns the enabled user holding (issuer, sub) and its username, through the admission every external
// source shares (useradmin.Admin.Admit): without one, a user is provisioned only for a person holding a role group,
// named by preferred_username (the token's, else, with openID, userinfo's). Only a user created here has the
// token's roles recorded; a holder's stay as their last sign-in through the provider left them.
func (v *OAuthVerifier) account(ctx context.Context, c claims, groups []string, info *cachedInfo, openID bool, token string) (string, string, error) {
	res := identity.Result{Issuer: v.cfg.Issuer, Subject: c.sub, Username: c.username, Groups: groups}
	if res.Username == "" && info != nil {
		res.Username = info.username
	}
	adm, err := v.admin.Admit(ctx, res, v.cfg.GroupPrefix, v.cfg.Accounts, false)
	// The name matters only to a creation, which wrote nothing: userinfo is asked only then.
	if errors.Is(err, identity.ErrNoUsername) && info == nil && openID {
		got, ierr := v.userInfo(ctx, c.sub, token)
		if ierr != nil {
			return "", "", ierr
		}
		res.Username = got.username
		adm, err = v.admin.Admit(ctx, res, v.cfg.GroupPrefix, v.cfg.Accounts, false)
	}
	switch {
	case errors.Is(err, identity.ErrDisabled), errors.Is(err, identity.ErrLinkRequired), errors.Is(err, identity.ErrNoUsername),
		errors.Is(err, identity.ErrUsernameFormat), errors.Is(err, identity.ErrNoRole), errors.Is(err, identity.ErrNotLinked):
		return "", "", ErrNoAccount
	case err != nil:
		return "", "", fmt.Errorf("%w: admit: %w", ErrUnavailable, err)
	}
	return adm.ID, adm.Username, nil
}

type claims struct {
	sub, username string
	scopes        []string
	groups        []string
	hasGroups     bool
}

// verify checks the token as webhooks-mcp does: RS256 only, typ at+jwt, a known kid, exact iss and
// aud, and exp, nbf and iat within the skew.
func (v *OAuthVerifier) verify(ctx context.Context, token string) (claims, error) {
	parts := strings.Split(token, ".")
	var header struct {
		Alg  string          `json:"alg"`
		Typ  string          `json:"typ"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "RS256" || header.Kid == "" || header.Crit != nil ||
		(!strings.EqualFold(header.Typ, accessTokenTyp) && !strings.EqualFold(header.Typ, accessTokenMedia)) {
		return claims{}, errInvalidToken
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return claims{}, err
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if key == nil || err != nil {
		return claims{}, errInvalidToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return claims{}, errInvalidToken
	}
	var body map[string]json.RawMessage
	if err := decodeSegment(parts[1], &body); err != nil {
		return claims{}, errInvalidToken
	}
	now := v.now()
	exp, ok := timeClaim(body, "exp")
	if !ok || !exp.After(now.Add(-clockSkew)) || stringClaim(body, "iss") != v.cfg.Issuer || !audienceHolds(body["aud"], v.cfg.Resource) {
		return claims{}, errInvalidToken
	}
	for _, name := range []string{"nbf", "iat"} {
		if _, present := body[name]; !present {
			continue
		}
		if t, ok := timeClaim(body, name); !ok || t.After(now.Add(clockSkew)) {
			return claims{}, errInvalidToken
		}
	}
	scopes, ok := scopesOf(body)
	c := claims{sub: stringClaim(body, "sub"), scopes: scopes, username: stringClaim(body, "preferred_username")}
	if c.sub == "" || !ok {
		return claims{}, errInvalidToken
	}
	if raw, ok := body["groups"]; ok && string(raw) != "null" {
		if json.Unmarshal(raw, &c.groups) != nil {
			return claims{}, errInvalidToken
		}
		c.groups, c.hasGroups = append([]string{}, c.groups...), true
	}
	return c, nil
}

func decodeSegment(seg string, into any) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

func stringClaim(body map[string]json.RawMessage, name string) string {
	var s string
	if json.Unmarshal(body[name], &s) != nil {
		return ""
	}
	return s
}

// timeClaim reads a NumericDate; a string, a boolean or a non-finite number is not one.
func timeClaim(body map[string]json.RawMessage, name string) (time.Time, bool) {
	var f float64
	if raw, ok := body[name]; !ok || json.Unmarshal(raw, &f) != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

func audienceHolds(raw json.RawMessage, resource string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == resource
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && slices.Contains(many, resource)
}

// scopesOf reads scp (a list) or, without it, scope (space-separated, RFC 9068). An scp that is not a
// list of strings is not read as scope: ok is false and the token is refused.
func scopesOf(body map[string]json.RawMessage) ([]string, bool) {
	if raw, ok := body["scp"]; ok {
		var scp []string
		return scp, json.Unmarshal(raw, &scp) == nil
	}
	return strings.Fields(stringClaim(body, "scope")), true
}

// key returns the issuer's key kid, or nil for an unknown kid. A held key set serves without waiting.
// One fetch runs at a time, outside the lock, at most once per refetchMin; a set older than keysMaxAge is never used.
func (v *OAuthVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	now := v.now()
	if k, ok := v.keys[kid]; ok && v.fresh(now) {
		v.mu.Unlock()
		return k, nil
	}
	wait := v.keyFetch
	if since := now.Sub(v.lastAttempt); wait == nil && (v.lastAttempt.IsZero() || since < 0 || since >= refetchMin) {
		v.lastAttempt = now
		done := make(chan struct{})
		v.keyFetch, wait = done, done
		go v.refreshKeys(context.WithoutCancel(ctx), done)
	}
	v.mu.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ErrIssuerUnavailable
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.fresh(v.now()) {
		return nil, ErrIssuerUnavailable
	}
	return v.keys[kid], nil
}

// refreshKeys fetches the key set and, on success, replaces the held one. It must release its waiters
// however it ends: a panic in the fetch is a failed fetch.
func (v *OAuthVerifier) refreshKeys(ctx context.Context, done chan struct{}) {
	var keys map[string]*rsa.PublicKey
	var userinfo string
	err := errFetch
	defer func() {
		if r := recover(); r != nil && v.cfg.Log != nil {
			// The panic's type and message only: never the token or key material.
			v.cfg.Log.ErrorContext(ctx, "mcp: key fetch panicked", slog.String("panic", fmt.Sprintf("%T: %v", r, r)))
		}
		v.mu.Lock()
		if err == nil {
			v.keys, v.userinfo, v.fetched = keys, userinfo, v.now()
		}
		v.keyFetch = nil
		v.mu.Unlock()
		close(done)
	}()
	keys, userinfo, err = v.fetchKeys(ctx)
}

func (v *OAuthVerifier) fresh(now time.Time) bool {
	age := now.Sub(v.fetched)
	return len(v.keys) > 0 && !v.fetched.IsZero() && age >= 0 && age < keysMaxAge
}

func (v *OAuthVerifier) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, string, error) {
	var disc struct {
		Issuer   string `json:"issuer"`
		JWKSURI  string `json:"jwks_uri"`
		Userinfo string `json:"userinfo_endpoint"`
	}
	if err := v.getJSON(ctx, v.cfg.Issuer+discoveryPath, "", &disc); err != nil {
		return nil, "", err
	}
	if disc.Issuer != v.cfg.Issuer || !v.onIssuerHost(disc.JWKSURI) || (disc.Userinfo != "" && !v.onIssuerHost(disc.Userinfo)) {
		return nil, "", errFetch
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := v.getJSON(ctx, disc.JWKSURI, "", &set); err != nil {
		return nil, "", err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, raw := range set.Keys {
		if kid, k, ok := rsaKey(raw); ok {
			keys[kid] = k
		}
	}
	if len(keys) == 0 {
		return nil, "", errFetch
	}
	return keys, disc.Userinfo, nil
}

// onIssuerHost reports whether raw is an https URL on the issuer's host and port.
func (v *OAuthVerifier) onIssuerHost(raw string) bool {
	u, err := url.Parse(raw)
	iss, _ := url.Parse(v.cfg.Issuer)
	return err == nil && u.Scheme == "https" && u.User == nil && hostPort(u) == hostPort(iss)
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// rsaKey reads one RS256 signing key of at least 2048 bits from a JWK; anything else is skipped.
func rsaKey(raw json.RawMessage) (string, *rsa.PublicKey, bool) {
	var jwk struct {
		Kty, Kid, Use, Alg, N, E string
	}
	if json.Unmarshal(raw, &jwk) != nil || jwk.Kty != "RSA" || jwk.Kid == "" ||
		(jwk.Use != "" && jwk.Use != "sig") || (jwk.Alg != "" && jwk.Alg != "RS256") {
		return "", nil, false
	}
	n, errN := base64.RawURLEncoding.DecodeString(jwk.N)
	e, errE := base64.RawURLEncoding.DecodeString(jwk.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
		return "", nil, false
	}
	k := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if k.N.BitLen() < minRSAKeyBits || k.E < 3 || k.E%2 == 0 {
		return "", nil, false
	}
	return jwk.Kid, k, true
}

// statusError is an issuer answer other than 200.
type statusError struct{ status int }

func (e statusError) Error() string { return "mcp: issuer answered " + strconv.Itoa(e.status) }

// getJSON fetches url, with token as bearer when set, and decodes at most maxIssuerBody bytes of JSON.
func (v *OAuthVerifier) getJSON(ctx context.Context, url, token string, into any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errFetch
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := v.client.Do(req)
	if err != nil {
		return errFetch
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return statusError{res.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxIssuerBody+1))
	if err != nil || len(body) > maxIssuerBody || json.Unmarshal(body, into) != nil {
		return errFetch
	}
	return nil
}

// userInfo returns userinfo's answer for sub, cached for rolesCacheTTL and fetched once for concurrent
// callers. The issuer refusing the token (401, 403) is errInvalidToken; any other failure is unavailability.
func (v *OAuthVerifier) userInfo(ctx context.Context, sub, token string) (cachedInfo, error) {
	now := v.now()
	v.infoMu.Lock()
	if c, ok := v.infos[sub]; ok {
		if age := now.Sub(c.fetched); age >= 0 && age < rolesCacheTTL {
			v.infoMu.Unlock()
			return c, nil
		}
	}
	call, joined := v.infoCalls[sub]
	if !joined {
		call = &infoCall{done: make(chan struct{})}
		v.infoCalls[sub] = call
	}
	v.infoMu.Unlock()
	if !joined {
		v.leadInfo(ctx, call, sub, token)
	}
	select {
	case <-call.done:
		return call.info, call.err
	case <-ctx.Done():
		return cachedInfo{}, ErrIssuerUnavailable
	}
}

// leadInfo runs the fetch for call and releases its waiters however it ends; a panic is re-raised after.
func (v *OAuthVerifier) leadInfo(ctx context.Context, call *infoCall, sub, token string) {
	call.err = ErrIssuerUnavailable
	defer func() {
		v.infoMu.Lock()
		delete(v.infoCalls, sub)
		if call.err == nil {
			v.remember(sub, call.info)
		}
		v.infoMu.Unlock()
		close(call.done)
	}()
	call.info, call.err = v.fetchInfo(ctx, sub, token)
}

func (v *OAuthVerifier) fetchInfo(ctx context.Context, sub, token string) (cachedInfo, error) {
	v.mu.Lock()
	endpoint := v.userinfo
	v.mu.Unlock()
	if endpoint == "" {
		return cachedInfo{fetched: v.now()}, nil
	}
	var info struct {
		Sub      string   `json:"sub"`
		Groups   []string `json:"groups"`
		Username string   `json:"preferred_username"`
	}
	err := v.getJSON(ctx, endpoint, token, &info)
	var status statusError
	switch {
	case errors.As(err, &status) && (status.status == http.StatusUnauthorized || status.status == http.StatusForbidden):
		return cachedInfo{}, errInvalidToken
	case err != nil:
		return cachedInfo{}, ErrIssuerUnavailable
	case info.Sub != sub:
		return cachedInfo{}, errInvalidToken
	}
	return cachedInfo{groups: info.Groups, username: info.Username, fetched: v.now()}, nil
}

// remember caches info under sub, holding at most maxRolesCached subjects; infoMu is held.
func (v *OAuthVerifier) remember(sub string, info cachedInfo) {
	now := v.now()
	if len(v.infos) >= maxRolesCached {
		for k, e := range v.infos {
			if age := now.Sub(e.fetched); age < 0 || age >= rolesCacheTTL {
				delete(v.infos, k)
			}
		}
		if len(v.infos) >= maxRolesCached {
			clear(v.infos)
		}
	}
	v.infos[sub] = info
}
