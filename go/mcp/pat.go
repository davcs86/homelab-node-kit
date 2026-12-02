package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
)

// PATVerifier authenticates personal access tokens sent as a bearer token (an rpc.Authenticator). The
// principal is the token's user, with the user's current roles and the token's scopes.
type PATVerifier struct {
	tokens *session.Tokens
}

var _ rpc.Authenticator = (*PATVerifier)(nil)

// NewPATVerifier returns the verifier over tokens.
func NewPATVerifier(tokens *session.Tokens) (*PATVerifier, error) {
	if tokens == nil {
		return nil, errors.New("mcp: personal access tokens need the token store")
	}
	return &PATVerifier{tokens: tokens}, nil
}

// Authenticate resolves a bearer token. ok is false without one, or for a JWT, which OAuthVerifier handles.
func (v *PATVerifier) Authenticate(ctx context.Context, h http.Header) (principal.Principal, bool, error) {
	token, ok, err := bearer(h)
	if err != nil || !ok || strings.Contains(token, ".") {
		return principal.Principal{}, false, err
	}
	p, err := v.tokens.Resolve(ctx, token)
	switch {
	case errors.Is(err, session.ErrInvalid):
		return principal.Principal{}, false, err
	case err != nil:
		return principal.Principal{}, false, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return p, true, nil
}
