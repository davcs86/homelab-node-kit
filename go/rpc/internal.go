package rpc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/davcs86/homelab-node-kit/go/principal"
)

// SessionHeader carries a user's session token from the tenant's UI server.
const SessionHeader = "X-Session-Token"

// minInternalTokenLen refuses a guessable shared secret.
const minInternalTokenLen = 32

// InternalToken authenticates the tenant's own UI server by its shared bearer secret.
// It is the only authenticator that produces the internal service principal.
type InternalToken struct {
	sum [sha256.Size]byte
}

var errInternalToken = errors.New("rpc: invalid internal token")

// InternalTokenAuthenticator returns the authenticator for token; a token shorter than 32 characters is refused.
func InternalTokenAuthenticator(token string) (*InternalToken, error) {
	if len(token) < minInternalTokenLen {
		return nil, errors.New("rpc: the internal token must be at least 32 characters")
	}
	return &InternalToken{sum: sha256.Sum256([]byte(token))}, nil
}

// Valid reports whether h carries exactly one Authorization header holding the internal token.
// Digests are compared so the time taken does not depend on the presented token's length.
func (t *InternalToken) Valid(h http.Header) bool {
	v := h.Values("Authorization")
	if len(v) != 1 {
		return false
	}
	tok, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(sum[:], t.sum[:]) == 1
}

// Authenticate returns the internal service for the internal token. With a session header it defers
// (ok false) to the session authenticator; any other Authorization header is refused.
func (t *InternalToken) Authenticate(_ context.Context, h http.Header) (principal.Principal, bool, error) {
	if len(h.Values("Authorization")) == 0 {
		return principal.Principal{}, false, nil
	}
	if !t.Valid(h) {
		return principal.Principal{}, false, errInternalToken
	}
	if len(h.Values(SessionHeader)) > 0 {
		return principal.Principal{}, false, nil
	}
	return principal.Principal{Kind: principal.Service, Service: principal.InternalService}, true, nil
}
