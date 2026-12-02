// Package rpc holds what the Connect interceptor chain needs to authorize a call.
package rpc

// MethodAccess is the generated access rule of one RPC, keyed by its Connect procedure.
// Exactly one of Permission, Public, Service and Authenticated is set.
type MethodAccess struct {
	Permission    string
	Public        bool
	Service       bool
	Authenticated bool // any user principal, no permission
	ResourceType  string
	ResourceField string // empty with ResourceType set: a list method
	MCPTool       bool
}
