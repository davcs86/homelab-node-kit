// Package acl decides whether a principal holds a permission.
package acl

import (
	"context"

	"github.com/davcs86/homelab-node-kit/go/principal"
)

// Authorizer answers the interceptor chain's access questions.
type Authorizer interface {
	// Allow reports whether p holds permission, globally or, when resourceID is set, on that resource.
	Allow(ctx context.Context, p principal.Principal, permission, resourceType, resourceID string) (bool, error)
	// Visible returns the resources of resourceType on which p holds permission: all of them, or ids.
	Visible(ctx context.Context, p principal.Principal, permission, resourceType string) (all bool, ids []string, err error)
}
