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
	db       *store.DB
	roles    acl.RoleSet
	tokens   *session.Tokens
	authMode string
	log      *slog.Logger
}

var (
	_ identityv1connect.AdminServiceHandler       = (*Service)(nil)
	_ identityv1connect.AccessTokenServiceHandler = (*Service)(nil)
)

// New returns the service. authMode is AUTH_MODE; log receives one audit line per mutation and the causes
// of internal errors.
func New(db *store.DB, roles acl.RoleSet, authMode string, log *slog.Logger) (*Service, error) {
	if db == nil || log == nil {
		return nil, errors.New("adminsvc: the service needs a database and a logger")
	}
	switch authMode {
	case sessionsvc.AuthModeLocal, sessionsvc.AuthModeBoth, sessionsvc.AuthModeOIDC:
	default:
		return nil, fmt.Errorf("adminsvc: AUTH_MODE must be one of %s, %s or %s",
			sessionsvc.AuthModeLocal, sessionsvc.AuthModeBoth, sessionsvc.AuthModeOIDC)
	}
	return &Service{db: db, roles: roles, tokens: session.NewTokens(db), authMode: authMode, log: log}, nil
}

func (s *Service) ListUsers(ctx context.Context, req *connect.Request[identityv1.ListUsersRequest]) (*connect.Response[identityv1.ListUsersResponse], error) {
	all, ids := rpc.VisibleFromContext(ctx)
	users, err := useradmin.List(ctx, s.db)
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

func (s *Service) CreateUser(ctx context.Context, req *connect.Request[identityv1.CreateUserRequest]) (_ *connect.Response[identityv1.CreateUserResponse], err error) {
	var target string
	defer func() { s.audit(ctx, "CreateUser", target, err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if s.authMode == sessionsvc.AuthModeOIDC {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("users sign in through oidc; local users cannot be created"))
	}
	m := req.Msg
	if target, err = local.Create(ctx, s.db, m.GetUsername(), m.GetPassword(), m.GetRoles()...); err != nil {
		return nil, s.fail(ctx, "create user", err)
	}
	u, err := useradmin.Get(ctx, s.db, target)
	if err != nil {
		return nil, s.fail(ctx, "read user", err)
	}
	return connect.NewResponse(&identityv1.CreateUserResponse{User: managed(u)}), nil
}

func (s *Service) SetUserDisabled(ctx context.Context, req *connect.Request[identityv1.SetUserDisabledRequest]) (_ *connect.Response[identityv1.SetUserDisabledResponse], err error) {
	defer func() { s.audit(ctx, "SetUserDisabled", req.Msg.GetUserId(), err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if err := useradmin.SetDisabled(ctx, s.db, req.Msg.GetUserId(), req.Msg.GetDisabled()); err != nil {
		return nil, s.fail(ctx, "set disabled", err)
	}
	return connect.NewResponse(&identityv1.SetUserDisabledResponse{}), nil
}

func (s *Service) ResetPassword(ctx context.Context, req *connect.Request[identityv1.ResetPasswordRequest]) (_ *connect.Response[identityv1.ResetPasswordResponse], err error) {
	defer func() { s.audit(ctx, "ResetPassword", req.Msg.GetUserId(), err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if s.authMode == sessionsvc.AuthModeOIDC {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("users sign in through oidc; local passwords are not used"))
	}
	if err := useradmin.ResetPassword(ctx, s.db, req.Msg.GetUserId(), req.Msg.GetPassword()); err != nil {
		return nil, s.fail(ctx, "reset password", err)
	}
	return connect.NewResponse(&identityv1.ResetPasswordResponse{}), nil
}

func (s *Service) AssignRole(ctx context.Context, req *connect.Request[identityv1.AssignRoleRequest]) (_ *connect.Response[identityv1.AssignRoleResponse], err error) {
	defer func() { s.audit(ctx, "AssignRole", req.Msg.GetUserId(), err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if err := useradmin.AssignRole(ctx, s.db, req.Msg.GetUserId(), req.Msg.GetRole()); err != nil {
		return nil, s.fail(ctx, "assign role", err)
	}
	return connect.NewResponse(&identityv1.AssignRoleResponse{}), nil
}

func (s *Service) RevokeRole(ctx context.Context, req *connect.Request[identityv1.RevokeRoleRequest]) (_ *connect.Response[identityv1.RevokeRoleResponse], err error) {
	defer func() { s.audit(ctx, "RevokeRole", req.Msg.GetUserId(), err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if err := acl.CheckRole(ctx, s.db, req.Msg.GetRole()); err != nil {
		return nil, s.fail(ctx, "check role", err)
	}
	if err := useradmin.RevokeRole(ctx, s.db, req.Msg.GetUserId(), req.Msg.GetRole()); err != nil {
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

func (s *Service) CreateToken(ctx context.Context, req *connect.Request[identityv1.CreateTokenRequest]) (_ *connect.Response[identityv1.CreateTokenResponse], err error) {
	var target string
	defer func() { s.audit(ctx, "CreateToken", target, err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	p := principal.FromContext(ctx)
	m := req.Msg
	scopes := s.roles.Scopes()
	for _, name := range m.GetScopes() {
		if perms, ok := scopes[name]; ok && !s.grantable(p, perms) {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("scope %q holds a permission you do not have", name))
		}
	}
	token, id, err := useradmin.CreateToken(ctx, s.db, s.roles, p.UserID, m.GetName(), m.GetScopes(), m.GetTtl().AsDuration())
	if err != nil {
		return nil, s.fail(ctx, "create token", err)
	}
	target = id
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

func (s *Service) RevokeToken(ctx context.Context, req *connect.Request[identityv1.RevokeTokenRequest]) (_ *connect.Response[identityv1.RevokeTokenResponse], err error) {
	defer func() { s.audit(ctx, "RevokeToken", req.Msg.GetId(), err) }()
	if err := s.mutator(ctx); err != nil {
		return nil, err
	}
	if err := s.tokens.Revoke(ctx, principal.FromContext(ctx).UserID, req.Msg.GetId()); err != nil {
		return nil, s.fail(ctx, "revoke token", err)
	}
	return connect.NewResponse(&identityv1.RevokeTokenResponse{}), nil
}

// mutator refuses every caller but a user signed in with a session: no service, no access token.
func (s *Service) mutator(ctx context.Context) error {
	if p := principal.FromContext(ctx); p.Kind != principal.User || !p.Session {
		return connect.NewError(connect.CodePermissionDenied, errors.New("only a signed-in session may make this change"))
	}
	return nil
}

// grantable reports whether p holds every permission in perms through its roles, narrowed by its scopes.
func (s *Service) grantable(p principal.Principal, perms []string) bool {
	held := s.roles.Permissions(p.Roles, p.Scopes)
	for _, perm := range perms {
		if !slices.Contains(held, perm) {
			return false
		}
	}
	return true
}

// audit writes the mutation's one line. It names ids and the outcome only, never request content.
func (s *Service) audit(ctx context.Context, action, target string, err error) {
	outcome := "ok"
	if err != nil {
		outcome = connect.CodeOf(err).String()
	}
	s.log.InfoContext(ctx, "audit",
		slog.String("actor_id", principal.FromContext(ctx).UserID),
		slog.String("action", action),
		slog.String("target_id", target),
		slog.String("outcome", outcome))
}

// fail maps an operation's error to the caller's answer; anything unexpected is logged and made opaque.
func (s *Service) fail(ctx context.Context, op string, err error) error {
	var notLocal *useradmin.NotLocalError
	var undeclared *useradmin.UndeclaredScopeError
	switch {
	case errors.Is(err, useradmin.ErrLastManager):
		e := connect.NewError(connect.CodeFailedPrecondition, errors.New("no other enabled user would be able to manage users"))
		if d, derr := connect.NewErrorDetail(&identityv1.AdminRefusal{Reason: identityv1.AdminRefusal_REASON_LAST_MANAGER}); derr == nil {
			e.AddDetail(d)
		}
		return e
	case errors.As(err, &notLocal):
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the user's identity comes from %s, not local", notLocal.Source))
	case errors.As(err, &undeclared):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("scope %q is not declared", undeclared.Scope))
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
