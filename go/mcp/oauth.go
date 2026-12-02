package mcp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/store"
)

// The OAuth resource server's limits, as webhooks-mcp proved them against Authelia.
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

var (
	// ErrInsufficientScope refuses a valid token without the required scope or any scope roles.yaml declares.
	ErrInsufficientScope = errors.New("mcp: the token lacks a required scope")
	// ErrIssuerUnavailable means a key was needed and no key set fetched within the last hour is held.
	ErrIssuerUnavailable = errors.New("mcp: the issuer cannot be reached")
	// ErrNoAccount refuses a valid token whose subject has no enabled user in this tenant.
	ErrNoAccount = errors.New("mcp: no enabled user has this identity")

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
}

// OAuthVerifier authenticates OAuth access tokens issued for the MCP endpoint (an rpc.Authenticator).
type OAuthVerifier struct {
	cfg    OAuthConfig
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	userinfo    string
	fetched     time.Time
	lastAttempt time.Time

	rolesMu sync.Mutex
	roles   map[string]cachedGroups
}

type cachedGroups struct {
	groups  []string
	fetched time.Time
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
	client := cfg.Client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &OAuthVerifier{cfg: cfg, client: client, now: time.Now, roles: map[string]cachedGroups{}}, nil
}

func checkIssuer(raw string) error {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || strings.HasSuffix(raw, "/") || strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return errors.New("config: MCP_OAUTH_ISSUER must be an https URL with no trailing slash, query or fragment")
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

// RequiredScope is the scope every token must carry.
func (v *OAuthVerifier) RequiredScope() string { return v.cfg.RequiredScope }

// MetadataHandler serves the protected-resource metadata.
func (v *OAuthVerifier) MetadataHandler() http.Handler {
	scopes := []string{v.cfg.RequiredScope}
	for name, perms := range v.cfg.Roles.Scopes() {
		if len(perms) > 0 && name != v.cfg.RequiredScope {
			scopes = append(scopes, name)
		}
	}
	slices.Sort(scopes[1:])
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
	if !slices.Contains(c.scopes, v.cfg.RequiredScope) {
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
	userID, err := v.linkedUser(ctx, c.sub)
	if err != nil {
		return principal.Principal{}, false, err
	}
	groups := c.groups
	if !c.hasGroups {
		if groups, err = v.userGroups(ctx, c.sub, token); err != nil {
			return principal.Principal{}, false, err
		}
	}
	return principal.Principal{Kind: principal.User, UserID: userID, Username: c.username, Roles: v.rolesOf(groups), Scopes: scopes}, true, nil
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
	token, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok {
		return "", false, nil
	}
	if token == "" || len(token) > maxTokenBytes || strings.ContainsAny(token, " \t\r\n") {
		return "", false, errInvalidToken
	}
	return token, true, nil
}

func (v *OAuthVerifier) rolesOf(groups []string) []string {
	defined := v.cfg.Roles.Roles()
	var roles []string
	for _, g := range groups {
		r, ok := strings.CutPrefix(g, v.cfg.GroupPrefix)
		if _, known := defined[r]; ok && known && !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	return roles
}

// linkedUser returns the enabled user whose identity is (issuer, sub).
func (v *OAuthVerifier) linkedUser(ctx context.Context, sub string) (string, error) {
	var id string
	var disabled bool
	err := v.cfg.DB.Reader().QueryRowContext(ctx, `SELECT u.id, u.disabled FROM identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = ? AND i.subject = ?`, v.cfg.Issuer, sub).Scan(&id, &disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && disabled):
		return "", ErrNoAccount
	case err != nil:
		return "", fmt.Errorf("mcp: read identity: %w", err)
	}
	return id, nil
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
	c := claims{sub: stringClaim(body, "sub"), scopes: scopesOf(body)}
	if c.sub == "" {
		return claims{}, errInvalidToken
	}
	c.username = stringClaim(body, "preferred_username")
	if c.username == "" {
		c.username = c.sub
	}
	if raw, ok := body["groups"]; ok {
		if json.Unmarshal(raw, &c.groups) != nil {
			return claims{}, errInvalidToken
		}
		c.hasGroups = true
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

// scopesOf reads scp (a list) or, without it, scope (space-separated).
func scopesOf(body map[string]json.RawMessage) []string {
	if raw, ok := body["scp"]; ok {
		var scp []string
		if json.Unmarshal(raw, &scp) != nil {
			return nil
		}
		return scp
	}
	return strings.Fields(stringClaim(body, "scope"))
}

// key returns the issuer's key kid, or nil for an unknown kid. Keys come from the issuer's discovery
// document, are used for at most keysMaxAge after a fetch, and are fetched at most once per refetchMin.
func (v *OAuthVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if k, ok := v.keys[kid]; ok && v.fresh(now) {
		return k, nil
	}
	if since := now.Sub(v.lastAttempt); v.lastAttempt.IsZero() || since < 0 || since >= refetchMin {
		v.lastAttempt = now
		if keys, userinfo, err := v.fetchKeys(ctx); err == nil {
			v.keys, v.userinfo, v.fetched = keys, userinfo, now
		}
	}
	if !v.fresh(now) {
		return nil, ErrIssuerUnavailable
	}
	return v.keys[kid], nil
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
	body, err := io.ReadAll(io.LimitReader(res.Body, maxIssuerBody+1))
	if err != nil || res.StatusCode != http.StatusOK || len(body) > maxIssuerBody || json.Unmarshal(body, into) != nil {
		return errFetch
	}
	return nil
}

// userGroups returns sub's groups from the userinfo endpoint, cached for rolesCacheTTL.
func (v *OAuthVerifier) userGroups(ctx context.Context, sub, token string) ([]string, error) {
	now := v.now()
	v.rolesMu.Lock()
	c, ok := v.roles[sub]
	v.rolesMu.Unlock()
	if age := now.Sub(c.fetched); ok && age >= 0 && age < rolesCacheTTL {
		return c.groups, nil
	}
	v.mu.Lock()
	endpoint := v.userinfo
	v.mu.Unlock()
	if endpoint == "" {
		return nil, nil
	}
	var info struct {
		Sub    string   `json:"sub"`
		Groups []string `json:"groups"`
	}
	if err := v.getJSON(ctx, endpoint, token, &info); err != nil {
		return nil, ErrIssuerUnavailable
	}
	if info.Sub != sub {
		return nil, errInvalidToken
	}
	v.rolesMu.Lock()
	defer v.rolesMu.Unlock()
	if len(v.roles) >= maxRolesCached {
		for k, e := range v.roles {
			if age := now.Sub(e.fetched); age < 0 || age >= rolesCacheTTL {
				delete(v.roles, k)
			}
		}
		if len(v.roles) >= maxRolesCached {
			clear(v.roles)
		}
	}
	v.roles[sub] = cachedGroups{groups: info.Groups, fetched: now}
	return info.Groups, nil
}
