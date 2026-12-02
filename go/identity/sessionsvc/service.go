// Package sessionsvc implements nodekit.identity.v1.SessionService: signing in with a local password,
// signing out, the caller's own account and password. Every tenant's API serves it behind the chain.
package sessionsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// AUTH_MODE values. Local and both allow password sign-in; oidc refuses it.
const (
	AuthModeLocal = "local"
	AuthModeBoth  = "both"
	AuthModeOIDC  = "oidc"
)

// Service implements identityv1connect.SessionServiceHandler.
type Service struct {
	db          *store.DB
	source      *local.Source
	sessions    *session.Manager
	roles       acl.RoleSet
	localSignIn bool
	oidcSignIn  bool
	oidc        *OIDC
	admin       *useradmin.Admin
	log         *slog.Logger
	limit       *limiter
	now         func() time.Time
}

// OIDC configures sign-in through the provider (CreateOIDCSession).
type OIDC struct {
	// Issuer is the provider; a request naming another is refused.
	Issuer string
	// GroupPrefix starts each group that grants a role: <GroupPrefix><role>.
	GroupPrefix string
	// Accounts decides what becomes of a person no user holds; empty means provision.
	Accounts identity.ExternalAccounts
}

// Option configures New.
type Option func(*Service) error

// WithOIDC opens CreateOIDCSession in the auth modes oidc and both.
func WithOIDC(cfg OIDC) Option {
	return func(s *Service) error {
		accounts, err := identity.ParseExternalAccounts(string(cfg.Accounts))
		switch {
		case err != nil:
			return fmt.Errorf("sessionsvc: OIDC.Accounts %w", err)
		case cfg.Issuer == "" || cfg.GroupPrefix == "":
			return errors.New("sessionsvc: OIDC needs the issuer and the group prefix")
		}
		cfg.Accounts = accounts
		s.oidc = &cfg
		return nil
	}
}

var _ identityv1connect.SessionServiceHandler = (*Service)(nil)

// New returns the service. authMode is AUTH_MODE; log receives the causes of internal errors only.
func New(db *store.DB, source *local.Source, sessions *session.Manager, roles acl.RoleSet, authMode string, log *slog.Logger, opts ...Option) (*Service, error) {
	if db == nil || source == nil || sessions == nil || log == nil {
		return nil, errors.New("sessionsvc: the service needs a database, the local source, the session manager and a logger")
	}
	var adminOpts []useradmin.Option
	if authMode == AuthModeOIDC {
		adminOpts = append(adminOpts, useradmin.WithoutLocalSignIn())
	}
	s := &Service{db: db, source: source, sessions: sessions, roles: roles, admin: useradmin.New(db, roles, log, adminOpts...), log: log,
		limit: newLimiter(maxTrackedKeys), now: time.Now}
	switch authMode {
	case AuthModeLocal:
		s.localSignIn = true
	case AuthModeBoth:
		s.localSignIn, s.oidcSignIn = true, true
	case AuthModeOIDC:
		s.oidcSignIn = true
	default:
		return nil, fmt.Errorf("sessionsvc: AUTH_MODE must be one of %s, %s or %s", AuthModeLocal, AuthModeBoth, AuthModeOIDC)
	}
	for _, opt := range opts {
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// errSignIn is the one answer to an unknown user, a wrong password and a disabled user.
func errSignIn() error {
	return connect.NewError(connect.CodeUnauthenticated, errors.New("invalid username or password"))
}

func errTooMany() error {
	return connect.NewError(connect.CodeResourceExhausted, errors.New("too many failed attempts; try again in a minute"))
}

// usernameKey folds case: usernames match without regard to it.
func usernameKey(username string) string { return "username:" + strings.ToLower(username) }

func (s *Service) SignIn(ctx context.Context, req *connect.Request[identityv1.SignInRequest]) (*connect.Response[identityv1.SignInResponse], error) {
	// Refusals that do not depend on the user come before Authenticate, which costs the same for every user.
	if !s.localSignIn {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("password sign-in is not enabled"))
	}
	m := req.Msg
	keys := []string{"address:" + m.GetClientAddress(), usernameKey(m.GetUsername())}
	at := s.now()
	if !s.limit.acquire(at, keys...) {
		return nil, errTooMany()
	}
	res, err := s.source.Authenticate(ctx, m.GetUsername(), m.GetPassword())
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		return nil, errSignIn()
	case errors.Is(err, identity.ErrLoginClosed):
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("sign-in is closed until the first user is created"))
	case err != nil:
		return nil, s.internal(ctx, "authenticate", err)
	}
	userID, err := identity.FindUser(ctx, s.db, res)
	switch {
	case errors.Is(err, identity.ErrDisabled), errors.Is(err, identity.ErrNoUser):
		return nil, errSignIn()
	case err != nil:
		return nil, s.internal(ctx, "find user", err)
	}
	// Roles are read first: a session created before a later failure would be stored with its token lost.
	roles, err := acl.UserRoles(ctx, s.db, userID)
	if err != nil {
		return nil, s.internal(ctx, "read roles", err)
	}
	token, expires, err := s.sessions.Create(ctx, userID, res.Issuer)
	if err != nil {
		return nil, s.internal(ctx, "create session", err)
	}
	s.limit.release(at, keys...)
	return connect.NewResponse(&identityv1.SignInResponse{
		SessionToken: token,
		ExpiresAt:    timestamppb.New(expires),
		User:         &identityv1.User{Id: userID, Username: res.Username, Roles: roles, Permissions: s.roles.Permissions(roles, nil)},
	}), nil
}

// errNoAccess is the one answer to a person who may not sign in here: no role group, not linked, disabled, or a
// username the kit cannot hold.
func errNoAccess() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("this account may not sign in here"))
}

// CreateOIDCSession signs in a person the UI server proved at the provider, or links them to its session's user.
func (s *Service) CreateOIDCSession(ctx context.Context, req *connect.Request[identityv1.CreateOIDCSessionRequest]) (*connect.Response[identityv1.CreateOIDCSessionResponse], error) {
	if !s.oidcSignIn || s.oidc == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("single sign-on is not enabled"))
	}
	m := req.Msg
	if m.GetIssuer() != s.oidc.Issuer {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this issuer is not trusted"))
	}
	res := identity.Result{Issuer: m.GetIssuer(), Subject: m.GetSubject(), Username: m.GetUsername(), Groups: m.GetGroups()}
	if token := m.GetLinkSessionToken(); token != "" {
		return s.link(ctx, token, res)
	}
	adm, err := s.admin.Admit(ctx, res, s.oidc.GroupPrefix, s.oidc.Accounts, true)
	switch {
	case errors.Is(err, identity.ErrLinkRequired):
		return nil, connect.NewError(connect.CodeAlreadyExists,
			errors.New("a user with this username exists; sign in with its password and link the account"))
	case errors.Is(err, identity.ErrNoRole):
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("no role in this tenant: none of your groups grants one"))
	case errors.Is(err, identity.ErrDisabled), errors.Is(err, identity.ErrNotLinked),
		errors.Is(err, identity.ErrNoUsername), errors.Is(err, identity.ErrUsernameFormat):
		return nil, errNoAccess()
	case err != nil:
		return nil, s.internal(ctx, "admit", err)
	}
	return s.startSession(ctx, adm.ID, res.Issuer)
}

// link gives the user of the session token the identity res and replaces that session with a new one.
func (s *Service) link(ctx context.Context, token string, res identity.Result) (*connect.Response[identityv1.CreateOIDCSessionResponse], error) {
	p, err := s.sessions.Resolve(ctx, token)
	switch {
	case errors.Is(err, session.ErrInvalid):
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the session has ended; sign in again"))
	case err != nil:
		return nil, s.internal(ctx, "resolve session", err)
	}
	err = s.admin.LinkSignedIn(ctx, p.UserID, res, s.oidc.GroupPrefix)
	switch {
	case errors.Is(err, identity.ErrIdentityTaken), errors.Is(err, identity.ErrAlreadyLinked):
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("this account is already linked"))
	case errors.Is(err, identity.ErrNoRole):
		return nil, errNoAccess()
	case errors.Is(err, useradmin.ErrLastManager):
		e := connect.NewError(connect.CodeFailedPrecondition, errors.New("no other enabled user would be able to manage users"))
		if d, derr := connect.NewErrorDetail(&identityv1.AdminRefusal{Reason: identityv1.AdminRefusal_REASON_LAST_MANAGER}); derr == nil {
			e.AddDetail(d)
		}
		return nil, e
	case errors.Is(err, identity.ErrNoUser):
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the session has ended; sign in again"))
	case err != nil:
		return nil, s.internal(ctx, "link", err)
	}
	out, err := s.startSession(ctx, p.UserID, res.Issuer)
	if err != nil {
		return nil, err
	}
	// The linked session ends: the browser holds only the token issued after the provider proved the person.
	if err := s.sessions.Revoke(ctx, token); err != nil {
		_ = s.sessions.Revoke(ctx, out.Msg.GetSessionToken())
		return nil, s.internal(ctx, "revoke linked session", err)
	}
	return out, nil
}

// startSession creates a session for userID, its roles read first so no stored session's token is lost.
func (s *Service) startSession(ctx context.Context, userID, issuer string) (*connect.Response[identityv1.CreateOIDCSessionResponse], error) {
	u, err := identity.Lookup(ctx, s.db, userID)
	if err != nil {
		return nil, s.internal(ctx, "read user", err)
	}
	roles, err := acl.UserRoles(ctx, s.db, userID)
	if err != nil {
		return nil, s.internal(ctx, "read roles", err)
	}
	token, expires, err := s.sessions.Create(ctx, userID, issuer)
	if err != nil {
		return nil, s.internal(ctx, "create session", err)
	}
	return connect.NewResponse(&identityv1.CreateOIDCSessionResponse{
		SessionToken: token,
		ExpiresAt:    timestamppb.New(expires),
		User:         &identityv1.User{Id: userID, Username: u.Username, Roles: roles, Permissions: s.roles.Permissions(roles, nil)},
	}), nil
}

func (s *Service) SignOut(ctx context.Context, req *connect.Request[identityv1.SignOutRequest]) (*connect.Response[identityv1.SignOutResponse], error) {
	if err := s.sessions.Revoke(ctx, req.Msg.GetSessionToken()); err != nil {
		return nil, s.internal(ctx, "revoke session", err)
	}
	return connect.NewResponse(&identityv1.SignOutResponse{}), nil
}

// WhoAmI answers from the principal, whose roles the chain read on this call.
func (s *Service) WhoAmI(ctx context.Context, _ *connect.Request[identityv1.WhoAmIRequest]) (*connect.Response[identityv1.WhoAmIResponse], error) {
	p := principal.FromContext(ctx)
	if p.Kind != principal.User {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	}
	return connect.NewResponse(&identityv1.WhoAmIResponse{User: &identityv1.User{
		Id: p.UserID, Username: p.Username, Roles: p.Roles, Permissions: s.roles.Permissions(p.Roles, p.Scopes),
	}}), nil
}

func (s *Service) ChangePassword(ctx context.Context, req *connect.Request[identityv1.ChangePasswordRequest]) (*connect.Response[identityv1.ChangePasswordResponse], error) {
	p := principal.FromContext(ctx)
	token := req.Header().Get(rpc.SessionHeader)
	if p.Kind != principal.User || token == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("changing a password needs a signed-in session"))
	}
	if !s.localSignIn {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("password sign-in is not enabled"))
	}
	key := usernameKey(p.Username)
	at := s.now()
	if !s.limit.acquire(at, key) {
		return nil, errTooMany()
	}
	res, err := s.source.Authenticate(ctx, p.Username, req.Msg.GetCurrentPassword())
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the current password is wrong"))
	case err != nil:
		return nil, s.internal(ctx, "authenticate", err)
	case res.Subject != p.UserID:
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	}
	s.limit.release(at, key)
	err = local.ChangePassword(ctx, s.db, p.UserID, req.Msg.GetNewPassword(), session.TokenHash(token))
	switch {
	case errors.Is(err, local.ErrPasswordLength):
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	case err != nil:
		return nil, s.internal(ctx, "change password", err)
	}
	return connect.NewResponse(&identityv1.ChangePasswordResponse{}), nil
}

// internal logs the cause and returns an opaque error. Never log request content here.
func (s *Service) internal(ctx context.Context, op string, cause error) error {
	s.log.ErrorContext(ctx, "sessionsvc: "+op+" failed", slog.String("error", cause.Error()))
	return connect.NewError(connect.CodeInternal, errors.New("internal error"))
}
