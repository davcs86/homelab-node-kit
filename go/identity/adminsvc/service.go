// Package adminsvc implements nodekit.identity.v1.AdminService and AccessTokenService over the operations in
// useradmin. Every tenant's API serves both behind the chain; only a session principal may call a mutation.
package adminsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/identity/sessionsvc"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// Service implements identityv1connect.AdminServiceHandler and identityv1connect.AccessTokenServiceHandler.
type Service struct {
	ops      *useradmin.Admin
	roles    acl.RoleSet
	tokens   *session.Tokens
	authMode string
	// noLocal is a tenant with no local identity source: nobody has a password here.
	noLocal bool
	log     *slog.Logger
}

// Option configures New.
type Option func(*Service)

// WithoutLocalSource is for a tenant whose identity sources hold no local one: no password is created or reset, and
// the lock-out guard counts only directory users.
func WithoutLocalSource() Option { return func(s *Service) { s.noLocal = true } }

var (
	_ identityv1connect.AdminServiceHandler       = (*Service)(nil)
	_ identityv1connect.AccessTokenServiceHandler = (*Service)(nil)
)

// New returns the service. authMode is AUTH_MODE; log receives one audit line per mutation and the causes
// of internal errors.
func New(db *store.DB, roles acl.RoleSet, authMode string, log *slog.Logger, opts ...Option) (*Service, error) {
	if db == nil || log == nil {
		return nil, errors.New("adminsvc: the service needs a database and a logger")
	}
	switch authMode {
	case sessionsvc.AuthModeLocal, sessionsvc.AuthModeBoth, sessionsvc.AuthModeOIDC:
	default:
		return nil, fmt.Errorf("adminsvc: AUTH_MODE must be one of %s, %s or %s",
			sessionsvc.AuthModeLocal, sessionsvc.AuthModeBoth, sessionsvc.AuthModeOIDC)
	}
	s := &Service{roles: roles, tokens: session.NewTokens(db), authMode: authMode, log: log}
	for _, o := range opts {
		o(s)
	}
	var adminOpts []useradmin.Option
	if !s.localPasswords() {
		adminOpts = append(adminOpts, useradmin.WithoutLocalSignIn())
	}
	s.ops = useradmin.New(db, roles, log, adminOpts...)
	return s, nil
}

// localPasswords reports whether anyone signs in with a local password here.
func (s *Service) localPasswords() bool {
	return !s.noLocal && s.authMode != sessionsvc.AuthModeOIDC
}

func (s *Service) ListUsers(ctx context.Context, req *connect.Request[identityv1.ListUsersRequest]) (*connect.Response[identityv1.ListUsersResponse], error) {
	all, ids := rpc.VisibleFromContext(ctx)
	users, err := s.ops.List(ctx)
	if err != nil {
		return nil, s.fail(ctx, "list users", err)
	}
	res := &identityv1.ListUsersResponse{}
	for _, u := range users {
		if len(res.Users) == int(req.Msg.GetLimit()) {
			break
		}
		if all || slices.Contains(ids, u.ID) {
			res.Users = append(res.Users, managed(u))
		}
	}
	return connect.NewResponse(res), nil
}

func (s *Service) CreateUser(ctx context.Context, req *connect.Request[identityv1.CreateUserRequest]) (*connect.Response[identityv1.CreateUserResponse], error) {
	actor, err := s.mutator(ctx, "CreateUser", "")
	if err != nil {
		return nil, err
	}
	if err := s.localUsers(ctx, actor, "CreateUser", ""); err != nil {
		return nil, err
	}
	m := req.Msg
	id, err := s.ops.CreateUser(ctx, actor, m.GetUsername(), m.GetPassword(), m.GetRoles()...)
	if err != nil {
		return nil, s.fail(ctx, "create user", err)
	}
	u, err := s.ops.Get(ctx, id)
	if err != nil {
		return nil, s.fail(ctx, "read user", err)
	}
	return connect.NewResponse(&identityv1.CreateUserResponse{User: managed(u)}), nil
}

func (s *Service) SetUserDisabled(ctx context.Context, req *connect.Request[identityv1.SetUserDisabledRequest]) (*connect.Response[identityv1.SetUserDisabledResponse], error) {
	actor, err := s.mutator(ctx, "SetUserDisabled", req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	if err := s.ops.SetDisabled(ctx, actor, req.Msg.GetUserId(), req.Msg.GetDisabled()); err != nil {
		return nil, s.fail(ctx, "set disabled", err)
	}
	return connect.NewResponse(&identityv1.SetUserDisabledResponse{}), nil
}

func (s *Service) ResetPassword(ctx context.Context, req *connect.Request[identityv1.ResetPasswordRequest]) (*connect.Response[identityv1.ResetPasswordResponse], error) {
	target := req.Msg.GetUserId()
	actor, err := s.mutator(ctx, "ResetPassword", target)
	if err != nil {
		return nil, err
	}
	if err := s.localUsers(ctx, actor, "ResetPassword", target); err != nil {
		return nil, err
	}
	if err := s.ops.ResetPassword(ctx, actor, target, req.Msg.GetPassword()); err != nil {
		return nil, s.fail(ctx, "reset password", err)
	}
	return connect.NewResponse(&identityv1.ResetPasswordResponse{}), nil
}

func (s *Service) AssignRole(ctx context.Context, req *connect.Request[identityv1.AssignRoleRequest]) (*connect.Response[identityv1.AssignRoleResponse], error) {
	actor, err := s.mutator(ctx, "AssignRole", req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	if err := s.ops.AssignRole(ctx, actor, req.Msg.GetUserId(), req.Msg.GetRole()); err != nil {
		return nil, s.fail(ctx, "assign role", err)
	}
	return connect.NewResponse(&identityv1.AssignRoleResponse{}), nil
}

func (s *Service) RevokeRole(ctx context.Context, req *connect.Request[identityv1.RevokeRoleRequest]) (*connect.Response[identityv1.RevokeRoleResponse], error) {
	target := req.Msg.GetUserId()
	actor, err := s.mutator(ctx, "RevokeRole", target)
	if err != nil {
		return nil, err
	}
	if _, ok := s.roles.Roles()[req.Msg.GetRole()]; !ok {
		err := fmt.Errorf("%w %q", acl.ErrUnknownRole, req.Msg.GetRole())
		s.ops.Audit(ctx, actor, "RevokeRole", target, err)
		return nil, s.fail(ctx, "revoke role", err)
	}
	if err := s.ops.RevokeRole(ctx, actor, target, req.Msg.GetRole()); err != nil {
		return nil, s.fail(ctx, "revoke role", err)
	}
	return connect.NewResponse(&identityv1.RevokeRoleResponse{}), nil
}

func (s *Service) ListRoles(context.Context, *connect.Request[identityv1.ListRolesRequest]) (*connect.Response[identityv1.ListRolesResponse], error) {
	roles := s.roles.Roles()
	res := &identityv1.ListRolesResponse{}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		res.Roles = append(res.Roles, &identityv1.Role{Name: name, Permissions: roles[name]})
	}
	return connect.NewResponse(res), nil
}

func (s *Service) ListTokens(ctx context.Context, _ *connect.Request[identityv1.ListTokensRequest]) (*connect.Response[identityv1.ListTokensResponse], error) {
	p := principal.FromContext(ctx)
	if !isSession(p) {
		return nil, errNotSession()
	}
	list, err := s.tokens.List(ctx, p.UserID)
	if err != nil {
		return nil, s.fail(ctx, "list tokens", err)
	}
	res := &identityv1.ListTokensResponse{}
	for _, t := range list {
		res.Tokens = append(res.Tokens, accessToken(t))
	}
	scopes := s.roles.Scopes()
	for _, name := range slices.Sorted(maps.Keys(scopes)) {
		if s.grantable(p, scopes[name]) {
			res.GrantableScopes = append(res.GrantableScopes, name)
		}
	}
	return connect.NewResponse(res), nil
}

func (s *Service) CreateToken(ctx context.Context, req *connect.Request[identityv1.CreateTokenRequest]) (*connect.Response[identityv1.CreateTokenResponse], error) {
	actor, err := s.mutator(ctx, "CreateToken", "")
	if err != nil {
		return nil, err
	}
	p := principal.FromContext(ctx)
	m := req.Msg
	scopes := s.roles.Scopes()
	for _, name := range m.GetScopes() {
		if perms, ok := scopes[name]; ok && !s.grantable(p, perms) {
			s.ops.Audit(ctx, actor, "CreateToken", "", useradmin.ErrDenied)
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("scope %q grants nothing you may hand on", name))
		}
	}
	token, id, err := s.ops.CreateToken(ctx, actor, p.UserID, m.GetName(), m.GetScopes(), m.GetTtl().AsDuration())
	if err != nil {
		return nil, s.fail(ctx, "create token", err)
	}
	list, err := s.tokens.List(ctx, p.UserID)
	if err != nil {
		return nil, s.fail(ctx, "list tokens", err)
	}
	res := &identityv1.CreateTokenResponse{Token: token}
	if i := slices.IndexFunc(list, func(t session.TokenInfo) bool { return t.ID == id }); i >= 0 {
		res.AccessToken = accessToken(list[i])
	}
	return connect.NewResponse(res), nil
}

func (s *Service) RevokeToken(ctx context.Context, req *connect.Request[identityv1.RevokeTokenRequest]) (*connect.Response[identityv1.RevokeTokenResponse], error) {
	actor, err := s.mutator(ctx, "RevokeToken", req.Msg.GetId())
	if err != nil {
		return nil, err
	}
	if err := s.ops.RevokeToken(ctx, actor, actor.ID, req.Msg.GetId()); err != nil {
		return nil, s.fail(ctx, "revoke token", err)
	}
	return connect.NewResponse(&identityv1.RevokeTokenResponse{}), nil
}

// isSession is true only for a user signed in with a session: never a service, never an access token.
func isSession(p principal.Principal) bool { return p.Kind == principal.User && p.Session }

func errNotSession() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("only a signed-in session may do this"))
}

// mutator returns the actor of a change, or audits the refusal of a caller that is not a session.
func (s *Service) mutator(ctx context.Context, action, target string) (useradmin.Actor, error) {
	p := principal.FromContext(ctx)
	actor := useradmin.UserActor(p.UserID)
	if !isSession(p) {
		s.ops.Audit(ctx, actor, action, target, useradmin.ErrDenied)
		return actor, errNotSession()
	}
	return actor, nil
}

// localUsers refuses, and audits, a local-password change while password sign-in is off.
func (s *Service) localUsers(ctx context.Context, actor useradmin.Actor, action, target string) error {
	if s.localPasswords() {
		return nil
	}
	s.ops.Audit(ctx, actor, action, target, useradmin.ErrLocalUsersOff)
	return s.fail(ctx, action, useradmin.ErrLocalUsersOff)
}

// grantable reports whether perms is not empty and p holds each of them through its roles, narrowed by its scopes.
func (s *Service) grantable(p principal.Principal, perms []string) bool {
	if len(perms) == 0 {
		return false
	}
	held := s.roles.Permissions(p.Roles, p.Scopes)
	for _, perm := range perms {
		if !slices.Contains(held, perm) {
			return false
		}
	}
	return true
}

// fail maps an operation's error to the caller's answer; anything unexpected is logged and made opaque.
func (s *Service) fail(ctx context.Context, op string, err error) error {
	var notLocal *useradmin.NotLocalError
	var undeclared *useradmin.UndeclaredScopeError
	var empty *useradmin.EmptyScopeError
	switch {
	case errors.Is(err, useradmin.ErrLastManager):
		e := connect.NewError(connect.CodeFailedPrecondition, errors.New("no other enabled user would be able to manage users"))
		if d, derr := connect.NewErrorDetail(&identityv1.AdminRefusal{Reason: identityv1.AdminRefusal_REASON_LAST_MANAGER}); derr == nil {
			e.AddDetail(d)
		}
		return e
	case errors.Is(err, useradmin.ErrLocalUsersOff) && s.authMode == sessionsvc.AuthModeOIDC:
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("users sign in through %s; local passwords are not used", s.authMode))
	case errors.Is(err, useradmin.ErrLocalUsersOff):
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("users sign in through the directory or the provider; local passwords are not used"))
	case errors.As(err, &notLocal):
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the user's identity comes from %s, not local", notLocal.Source))
	case errors.As(err, &undeclared):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("scope %q is not declared", undeclared.Scope))
	case errors.As(err, &empty):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("scope %q grants no permission", empty.Scope))
	case errors.Is(err, identity.ErrNoUser):
		return connect.NewError(connect.CodeNotFound, errors.New("no such user"))
	case errors.Is(err, session.ErrNoToken):
		return connect.NewError(connect.CodeNotFound, errors.New("no such access token"))
	case errors.Is(err, local.ErrUsernameTaken), errors.Is(err, session.ErrTokenNameTaken):
		return connect.NewError(connect.CodeAlreadyExists, errors.New("that name is taken"))
	case errors.Is(err, acl.ErrDirectoryUser):
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the user's roles come from directory groups"))
	case errors.Is(err, acl.ErrUnknownRole):
		return connect.NewError(connect.CodeInvalidArgument, errors.New("unknown role"))
	case errors.Is(err, local.ErrPasswordLength), errors.Is(err, local.ErrUsernameFormat):
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	s.log.ErrorContext(ctx, "adminsvc: "+op+" failed", slog.String("error", err.Error()))
	return connect.NewError(connect.CodeInternal, errors.New("internal error"))
}

func managed(u useradmin.User) *identityv1.ManagedUser {
	return &identityv1.ManagedUser{Id: u.ID, Username: u.Username, Roles: u.Roles, Disabled: u.Disabled, Source: u.Source}
}

func accessToken(t session.TokenInfo) *identityv1.AccessToken {
	at := &identityv1.AccessToken{Id: t.ID, Name: t.Name, Scopes: t.Scopes, ExpiresAt: timestamppb.New(t.ExpiresAt)}
	if !t.CreatedAt.IsZero() {
		at.CreatedAt = timestamppb.New(t.CreatedAt)
	}
	return at
}
