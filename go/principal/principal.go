// Package principal is the caller of an RPC as the interceptor chain established it.
package principal

import "context"

// Kind is what sort of caller a principal is. The zero value is Anonymous.
type Kind int

const (
	Anonymous Kind = iota
	User
	Service
)

func (k Kind) String() string {
	switch k {
	case User:
		return "user"
	case Service:
		return "service"
	default:
		return "anonymous"
	}
}

// InternalService names the tenant's own internal caller, the only one service-only methods admit.
const InternalService = "internal"

// Principal is who is calling: a user with roles, a named service, or anonymous.
type Principal struct {
	Kind     Kind
	UserID   string
	Username string
	Roles    []string
	Service  string
	Scopes   []string
	// Session is true only for a user signed in with a session, never for an access token.
	Session bool
}

type ctxKey struct{}

// NewContext returns ctx carrying p.
func NewContext(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the principal in ctx, or an anonymous one when there is none.
func FromContext(ctx context.Context) Principal {
	p, _ := ctx.Value(ctxKey{}).(Principal)
	return p
}
