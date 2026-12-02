// Package sessionsvc implements nodekit.identity.v1.SessionService: signing in with a password (local or the
// directory's) or through the provider, signing out, the caller's own account and password. Every tenant's API serves it behind the chain.
package sessionsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/davcs86/homelab-node-kit/go/acl"
	identityv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1"
	"github.com/davcs86/homelab-node-kit/go/gen/nodekit/identity/v1/identityv1connect"
	"github.com/davcs86/homelab-node-kit/go/identity"
	"github.com/davcs86/homelab-node-kit/go/identity/ldap"
	"github.com/davcs86/homelab-node-kit/go/identity/local"
	"github.com/davcs86/homelab-node-kit/go/principal"
	"github.com/davcs86/homelab-node-kit/go/rpc"
	"github.com/davcs86/homelab-node-kit/go/session"
	"github.com/davcs86/homelab-node-kit/go/store"
	"github.com/davcs86/homelab-node-kit/go/useradmin"
)

// AUTH_MODE values. Local and both allow password sign-in (local passwords, the directory's, or both); oidc refuses it.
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
	ldap        *LDAP
	admin       *useradmin.Admin
	log         *slog.Logger
	limit       *limiter
	now         func() time.Time
	// floor is the least time a refusal through the directory takes, measured from the start of the sign-in.
	floor time.Duration
	// withdraw clears the roles of an account linked to a person outside the tenant; tests slow it down.
	withdraw func(context.Context, identity.Result) error
}

// directoryRefusalFloor hides how long a refusal through the directory took to decide, the store's work included;
// the platform's directory decides in under 200 ms.
const directoryRefusalFloor = 500 * time.Millisecond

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

// LDAP configures password sign-in against the directory (identity/ldap), after the local source when there is one.
type LDAP struct {
	Source identity.Source
	// GroupPrefix starts each group that grants a role: <GroupPrefix><role>.
	GroupPrefix string
	// Accounts decides what becomes of a person no user holds; empty means provision.
	Accounts identity.ExternalAccounts
}

// WithLDAP adds the directory to password sign-in in the auth modes local and both.
func WithLDAP(cfg LDAP) Option {
	return func(s *Service) error {
		accounts, err := identity.ParseExternalAccounts(string(cfg.Accounts))
		switch {
		case err != nil:
			return fmt.Errorf("sessionsvc: LDAP.Accounts %w", err)
		case cfg.Source == nil || cfg.GroupPrefix == "":
			return errors.New("sessionsvc: LDAP needs the source and the group prefix")
		}
		cfg.Accounts = accounts
		s.ldap = &cfg
		return nil
	}
}

var _ identityv1connect.SessionServiceHandler = (*Service)(nil)

// New returns the service. source is the local password source, nil when the tenant has none; authMode is AUTH_MODE;
// log receives the causes of internal errors and an audit line for each refused sign-in.
func New(db *store.DB, source *local.Source, sessions *session.Manager, roles acl.RoleSet, authMode string, log *slog.Logger, opts ...Option) (*Service, error) {
	if db == nil || sessions == nil || log == nil {
		return nil, errors.New("sessionsvc: the service needs a database, the session manager and a logger")
	}
	var adminOpts []useradmin.Option
	if authMode == AuthModeOIDC || source == nil {
		adminOpts = append(adminOpts, useradmin.WithoutLocalSignIn())
	}
	s := &Service{db: db, source: source, sessions: sessions, roles: roles, admin: useradmin.New(db, roles, log, adminOpts...), log: log,
		limit: newLimiter(maxTrackedKeys), now: time.Now, floor: directoryRefusalFloor}
	s.withdraw = func(ctx context.Context, res identity.Result) error { return identity.Withdraw(ctx, s.db, res) }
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

// errUnavailable answers a sign-in the directory could not decide; it says nothing about the directory.
func errUnavailable() error {
	return connect.NewError(connect.CodeUnavailable, errors.New("sign-in is unavailable; try again later"))
}

// maxAuditedUsername bounds, in bytes, the attempted username an audit line holds.
const maxAuditedUsername = 64

// auditSignIn writes the one audit line of a sign-in refused before any user was found, naming the username tried.
func (s *Service) auditSignIn(ctx context.Context, username, outcome string) {
	if len(username) > maxAuditedUsername {
		username = strings.ToValidUTF8(username[:maxAuditedUsername], "")
	}
	s.log.InfoContext(ctx, "audit", slog.String("actor_kind", "person"), slog.String("username", strconv.QuoteToASCII(username)),
		slog.String("action", "SignIn"), slog.String("outcome", outcome))
}

// usernameKey folds case: usernames match without regard to it.
func usernameKey(username string) string { return "username:" + strings.ToLower(username) }

// SignIn tries the local password first, then, when it does not match, the directory's.
func (s *Service) SignIn(ctx context.Context, req *connect.Request[identityv1.SignInRequest]) (*connect.Response[identityv1.SignInResponse], error) {
	// Refusals that do not depend on the user come before Authenticate, which costs the same for every user.
	if !s.localSignIn || (s.source == nil && s.ldap == nil) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("password sign-in is not enabled"))
	}
	m := req.Msg
	began := time.Now()
	keys := []string{"address:" + m.GetClientAddress(), usernameKey(m.GetUsername())}
	at := s.now()
	if ok, report := s.limit.acquire(at, keys...); !ok {
		// One line per key and window: a spray past the limit is not amplified into the log.
		if report {
			s.auditSignIn(ctx, m.GetUsername(), "too_many")
		}
		return nil, errTooMany()
	}
	err := identity.ErrInvalidCredentials
	if s.source != nil {
		var res identity.Result
		if res, err = s.source.Authenticate(ctx, m.GetUsername(), m.GetPassword()); err == nil {
			return s.signInLocal(ctx, res, at, keys)
		}
	}
	switch {
	// With no local user at all, only local sign-in is closed: the directory still decides.
	case errors.Is(err, identity.ErrLoginClosed) && s.ldap == nil:
		s.auditSignIn(ctx, m.GetUsername(), "closed")
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("sign-in is closed until the first user is created"))
	case !errors.Is(err, identity.ErrInvalidCredentials) && !errors.Is(err, identity.ErrLoginClosed):
		return nil, s.internal(ctx, "authenticate", err)
	case s.ldap == nil:
		s.auditSignIn(ctx, m.GetUsername(), "invalid_credentials")
		return nil, errSignIn()
	}
	return s.signInDirectory(ctx, m, began, at, keys, s.source != nil)
}

func (s *Service) signInLocal(ctx context.Context, res identity.Result, at time.Time, keys []string) (*connect.Response[identityv1.SignInResponse], error) {
	userID, err := identity.FindUser(ctx, s.db, res)
	switch {
	case errors.Is(err, identity.ErrDisabled), errors.Is(err, identity.ErrNoUser):
		s.auditSignIn(ctx, res.Username, "invalid_credentials")
		return nil, errSignIn()
	case err != nil:
		return nil, s.internal(ctx, "find user", err)
	}
	user, token, expires, err := s.newSession(ctx, userID, res.Issuer)
	if err != nil {
		return nil, err
	}
	s.limit.release(at, keys...)
	return connect.NewResponse(&identityv1.SignInResponse{SessionToken: token, ExpiresAt: timestamppb.New(expires), User: user}), nil
}

// signInDirectory proves the password at the directory, then admits the person as a sign-in through the provider
// would be: the groups' roles are recorded, and a person with none is refused. localChecked: a local password was
// checked for this attempt first.
func (s *Service) signInDirectory(ctx context.Context, m *identityv1.SignInRequest, began, at time.Time, keys []string, localChecked bool) (*connect.Response[identityv1.SignInResponse], error) {
	res, err := s.ldap.Source.Authenticate(ctx, m.GetUsername(), m.GetPassword())
	var outside *ldap.NotInTenantError
	var down *ldap.UnavailableError
	switch {
	case errors.As(err, &outside):
		// The directory says the person is not in the tenant: an account linked to them loses its roles.
		if werr := s.withdraw(ctx, outside.Result); werr != nil {
			s.log.ErrorContext(ctx, "sessionsvc: clear the roles of a person outside the tenant failed", slog.String("error", werr.Error()))
		}
		return nil, s.refuse(ctx, began, m.GetUsername(), "not_in_tenant")
	case errors.Is(err, identity.ErrInvalidCredentials):
		return nil, s.refuse(ctx, began, m.GetUsername(), "invalid_credentials")
	case errors.As(err, &down):
		// Only an attempt for which no password was checked leaves the failure count.
		if !localChecked && !down.PasswordChecked {
			s.limit.release(at, keys...)
		}
		outcome := "unavailable"
		if down.Reason == "canceled" {
			// The client's doing, not an outage.
			outcome = "canceled"
			s.log.InfoContext(ctx, "sessionsvc: sign-in canceled")
		} else {
			s.log.WarnContext(ctx, "sessionsvc: directory unavailable", slog.String("reason", down.Reason), slog.String("class", down.Class()))
		}
		s.auditSignIn(ctx, m.GetUsername(), outcome)
		return nil, errUnavailable()
	case err != nil:
		return nil, s.internal(ctx, "authenticate at the directory", err)
	}
	adm, err := s.admin.Admit(ctx, res, s.ldap.GroupPrefix, s.ldap.Accounts, true)
	switch {
	case errors.Is(err, identity.ErrLinkRequired):
		return nil, connect.NewError(connect.CodeAlreadyExists,
			errors.New("a user with this username exists; an administrator must link the directory account to it"))
	case errors.Is(err, identity.ErrNoRole):
		return nil, errNoRole()
	case errors.Is(err, identity.ErrDisabled), errors.Is(err, identity.ErrNotLinked),
		errors.Is(err, identity.ErrNoUsername), errors.Is(err, identity.ErrUsernameFormat):
		return nil, errNoAccess()
	case err != nil:
		return nil, s.internal(ctx, "admit", err)
	}
	user, token, expires, err := s.newSession(ctx, adm.ID, res.Issuer)
	if err != nil {
		return nil, err
	}
	s.limit.release(at, keys...)
	return connect.NewResponse(&identityv1.SignInResponse{SessionToken: token, ExpiresAt: timestamppb.New(expires), User: user}), nil
}

// refuse answers a sign-in the directory refused, once the floor since began has passed; cut short before then, it
// answers as a canceled sign-in, whatever was decided.
func (s *Service) refuse(ctx context.Context, began time.Time, username, outcome string) error {
	wait := time.NewTimer(s.floor - time.Since(began))
	defer wait.Stop()
	select {
	case <-wait.C:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		s.log.InfoContext(ctx, "sessionsvc: sign-in canceled")
		s.auditSignIn(ctx, username, "canceled")
		return errUnavailable()
	}
	s.auditSignIn(ctx, username, outcome)
	return errSignIn()
}

// errNoRole is every external source's answer to a person proven but holding none of the tenant's role groups.
func errNoRole() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("no role in this tenant: none of your groups grants one"))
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
		return nil, errNoRole()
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

// startSession creates a session for userID and answers CreateOIDCSession.
func (s *Service) startSession(ctx context.Context, userID, issuer string) (*connect.Response[identityv1.CreateOIDCSessionResponse], error) {
	user, token, expires, err := s.newSession(ctx, userID, issuer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identityv1.CreateOIDCSessionResponse{SessionToken: token, ExpiresAt: timestamppb.New(expires), User: user}), nil
}

// newSession creates a session for userID, its user and roles read first so no stored session's token is lost.
func (s *Service) newSession(ctx context.Context, userID, issuer string) (*identityv1.User, string, time.Time, error) {
	u, err := identity.Lookup(ctx, s.db, userID)
	if err != nil {
		return nil, "", time.Time{}, s.internal(ctx, "read user", err)
	}
	roles, err := acl.UserRoles(ctx, s.db, userID)
	if err != nil {
		return nil, "", time.Time{}, s.internal(ctx, "read roles", err)
	}
	token, expires, err := s.sessions.Create(ctx, userID, issuer)
	if err != nil {
		return nil, "", time.Time{}, s.internal(ctx, "create session", err)
	}
	return &identityv1.User{Id: userID, Username: u.Username, Roles: roles, Permissions: s.roles.Permissions(roles, nil)}, token, expires, nil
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
	switch {
	case !s.localSignIn:
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("password sign-in is not enabled"))
	case s.source == nil:
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("passwords are kept by the directory, not here"))
	}
	key := usernameKey(p.Username)
	at := s.now()
	if ok, _ := s.limit.acquire(at, key); !ok {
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
