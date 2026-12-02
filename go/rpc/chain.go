package rpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"time"

	"buf.build/go/protovalidate"
	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/davcs86/homelab-node-kit/go/acl"
	"github.com/davcs86/homelab-node-kit/go/principal"
)

// Authenticator turns request headers into a principal. ok is false when the headers carry
// no credential it handles; an error means a credential it handles was refused.
type Authenticator interface {
	Authenticate(ctx context.Context, h http.Header) (p principal.Principal, ok bool, err error)
}

// Option configures NewHandler.
type Option func(*chain)

// WithLogger sets the logger for the per-call line; the default writes JSON to stdout.
func WithLogger(l *slog.Logger) Option { return func(c *chain) { c.log = l } }

type chain struct {
	methods map[string]MethodAccess
	auths   []Authenticator
	authz   acl.Authorizer
	log     *slog.Logger
}

// NewHandler returns the handler option that authenticates, validates and authorizes every
// call against methods, refusing any procedure methods does not name.
func NewHandler(methods map[string]MethodAccess, auths []Authenticator, authz acl.Authorizer, opts ...Option) connect.Option {
	c := &chain{
		methods: maps.Clone(methods),
		auths:   slices.Clone(auths),
		authz:   authz,
		log:     slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	}
	for _, o := range opts {
		o(c)
	}
	return connect.WithInterceptors(c)
}

type visibleKey struct{}

type visibility struct {
	all bool
	ids []string
}

// VisibleFromContext returns the resources a list method may return: all of them, or ids.
// Outside a list method it returns false and no ids.
func VisibleFromContext(ctx context.Context) (all bool, ids []string) {
	v, _ := ctx.Value(visibleKey{}).(visibility)
	return v.all, v.ids
}

var traceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// traceID takes x-trace-id only when it matches traceIDPattern, so the log never carries arbitrary header text.
func traceID(h http.Header) string {
	if id := h.Get("x-trace-id"); traceIDPattern.MatchString(id) {
		return id
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (c *chain) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (res connect.AnyResponse, err error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		start := time.Now()
		trace := traceID(req.Header())
		var p principal.Principal
		defer func() {
			var extra []any
			if r := recover(); r != nil {
				res, err = nil, connect.NewError(connect.CodeInternal, errors.New("internal error"))
				extra = []any{slog.Bool("panic", true), slog.String("stack", string(debug.Stack()))}
			}
			c.logCall(ctx, start, trace, req.Spec().Procedure, p, err, extra...)
		}()
		ctx, err = c.admit(ctx, req, &p)
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

// admit authenticates, validates and authorizes req, in that order. It sets *who once the
// caller is known and returns the context the service method runs with.
func (c *chain) admit(ctx context.Context, req connect.AnyRequest, who *principal.Principal) (context.Context, error) {
	rule, ok := c.methods[req.Spec().Procedure]
	if !ok {
		return ctx, connect.NewError(connect.CodePermissionDenied, errors.New("no access rule for this method"))
	}

	p, err := c.authenticate(ctx, req.Header())
	if err != nil {
		return ctx, err
	}
	*who = p
	if !rule.Public && p.Kind == principal.Anonymous {
		return ctx, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication required"))
	}
	ctx = principal.NewContext(ctx, p)

	msg, isProto := req.Any().(proto.Message)
	if !isProto {
		return ctx, connect.NewError(connect.CodeInternal, errors.New("request is not a protobuf message"))
	}
	if err := protovalidate.Validate(msg); err != nil {
		return ctx, connect.NewError(connect.CodeInvalidArgument, err)
	}

	switch {
	case rule.Public:
		return ctx, nil
	case rule.Service:
		if p.Kind != principal.Service || p.Service != principal.InternalService {
			return ctx, denied()
		}
		return ctx, nil
	case rule.Authenticated:
		if p.Kind != principal.User {
			return ctx, denied()
		}
		return ctx, nil
	case rule.Permission == "":
		return ctx, connect.NewError(connect.CodeInternal, errors.New("access rule names no permission"))
	case rule.ResourceType != "" && rule.ResourceField == "":
		all, ids, err := c.authz.Visible(ctx, p, rule.Permission, rule.ResourceType)
		if err != nil {
			return ctx, connect.NewError(connect.CodeInternal, errors.New("authorization failed"))
		}
		if !all && len(ids) == 0 {
			return ctx, denied()
		}
		return context.WithValue(ctx, visibleKey{}, visibility{all: all, ids: slices.Clone(ids)}), nil
	}

	var resourceID string
	if rule.ResourceField != "" {
		fd := msg.ProtoReflect().Descriptor().Fields().ByName(protoreflect.Name(rule.ResourceField))
		if fd == nil {
			return ctx, connect.NewError(connect.CodeInternal, errors.New("resource field not in request"))
		}
		resourceID = msg.ProtoReflect().Get(fd).String()
	}
	allowed, err := c.authz.Allow(ctx, p, rule.Permission, rule.ResourceType, resourceID)
	if err != nil {
		return ctx, connect.NewError(connect.CodeInternal, errors.New("authorization failed"))
	}
	if !allowed {
		return ctx, denied()
	}
	return ctx, nil
}

func denied() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
}

// authenticate returns the first principal an authenticator vouches for, or an anonymous one.
func (c *chain) authenticate(ctx context.Context, h http.Header) (principal.Principal, error) {
	for _, a := range c.auths {
		p, ok, err := a.Authenticate(ctx, h)
		if err != nil {
			return principal.Principal{}, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid credentials"))
		}
		if ok {
			return p, nil
		}
	}
	return principal.Principal{}, nil
}

// logCall writes the call's one line; it must never carry a header value, token or body.
func (c *chain) logCall(ctx context.Context, start time.Time, trace, procedure string, p principal.Principal, err error, extra ...any) {
	code, level := "ok", slog.LevelInfo
	if err != nil {
		code = connect.CodeOf(err).String()
		if c := connect.CodeOf(err); c == connect.CodeInternal || c == connect.CodeUnknown {
			level = slog.LevelError
		}
	}
	attrs := []any{
		slog.String("trace_id", trace),
		slog.String("procedure", procedure),
		slog.String("code", code),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
		slog.String("principal", p.Kind.String()),
	}
	switch p.Kind {
	case principal.User:
		attrs = append(attrs, slog.String("user_id", p.UserID))
	case principal.Service:
		attrs = append(attrs, slog.String("service", p.Service))
	}
	c.log.Log(ctx, level, "rpc", append(attrs, extra...)...)
}

func (c *chain) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler refuses every streaming call: the chain authorizes unary methods only.
func (c *chain) WrapStreamingHandler(connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		err := connect.NewError(connect.CodeUnimplemented, errors.New("streaming methods are not served"))
		c.logCall(ctx, time.Now(), traceID(conn.RequestHeader()), conn.Spec().Procedure, principal.Principal{}, err)
		return err
	}
}
