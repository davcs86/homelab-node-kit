// Package mcp serves a tenant's RPCs marked with the mcp_tool option as MCP tools over Streamable HTTP.
// A tool call is dispatched as a Connect call through the interceptor chain to the service method; no
// tool has a handler of its own.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"connectrpc.com/connect"

	"github.com/davcs86/homelab-node-kit/go/rpc"
)

// Tool is one entry of a generated mcp_tools.gen.json.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Method      string          `json:"method"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// LoadTools reads generated tool lists, one per protobuf package, and refuses a name used twice.
func LoadTools(lists ...[]byte) ([]Tool, error) {
	var all []Tool
	for _, b := range lists {
		var tools []Tool
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&tools); err != nil {
			return nil, fmt.Errorf("mcp: tool list: %w", err)
		}
		for _, t := range tools {
			if t.Name == "" || t.Method == "" || len(t.InputSchema) == 0 {
				return nil, fmt.Errorf("mcp: tool list: an entry lacks a name, method or input schema")
			}
			if slices.ContainsFunc(all, func(o Tool) bool { return o.Name == t.Name }) {
				return nil, fmt.Errorf("mcp: tool %q is defined twice", t.Name)
			}
			all = append(all, t)
		}
	}
	return all, nil
}

// Methods returns the access rules of the tools' methods only, for the chain behind the MCP listener:
// any other procedure, the kit's user administration and token services included, has no rule there
// and is refused. A tool whose method is not marked as a tool, or needs no permission, is an error.
func Methods(all map[string]rpc.MethodAccess, tools []Tool) (map[string]rpc.MethodAccess, error) {
	out := map[string]rpc.MethodAccess{}
	for _, t := range tools {
		rule, ok := all[t.Method]
		switch {
		case !ok:
			return nil, fmt.Errorf("mcp: tool %q names %s, which has no access rule", t.Name, t.Method)
		case !rule.MCPTool || rule.Permission == "":
			return nil, fmt.Errorf("mcp: tool %q names %s, which is not an MCP tool with a permission", t.Name, t.Method)
		}
		out[t.Method] = rule
	}
	return out, nil
}

// Dispatcher calls procedure with a protojson request through the interceptor chain and returns the
// protojson response. h carries the caller's credential; an error is a *connect.Error.
type Dispatcher interface {
	Dispatch(ctx context.Context, procedure string, h http.Header, request json.RawMessage) (json.RawMessage, error)
}

// forwarded are the request headers a tool call carries into its Connect call.
var forwarded = []string{"Authorization", "X-Trace-Id"}

// ConnectDispatcher dispatches in process to h, a handler serving Connect procedures behind the chain
// that rpc.NewHandler built for the MCP listener.
func ConnectDispatcher(h http.Handler) Dispatcher { return connectDispatcher{h} }

type connectDispatcher struct{ h http.Handler }

func (d connectDispatcher) Dispatch(ctx context.Context, procedure string, h http.Header, request json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(request)) == 0 || bytes.Equal(bytes.TrimSpace(request), []byte("null")) {
		request = json.RawMessage("{}")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, procedure, bytes.NewReader(request))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	for _, k := range forwarded {
		for _, v := range h.Values(k) {
			req.Header.Add(k, v)
		}
	}
	rec := &recorder{header: http.Header{}, code: http.StatusOK}
	d.h.ServeHTTP(rec, req)
	if rec.overflow {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("the result is too large"))
	}
	if rec.code == http.StatusOK {
		return json.RawMessage(rec.body.Bytes()), nil
	}
	var wire struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	var code connect.Code
	if json.Unmarshal(rec.body.Bytes(), &wire) != nil || code.UnmarshalText([]byte(wire.Code)) != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
	return nil, connect.NewError(code, errors.New(wire.Message))
}

// recorder is the in-process response of a dispatched call.
type recorder struct {
	header   http.Header
	code     int
	body     bytes.Buffer
	wrote    bool
	overflow bool
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.code, r.wrote = code, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if r.overflow || r.body.Len()+len(b) > maxResponseBytes {
		r.overflow = true
		return 0, errors.New("mcp: the result is too large")
	}
	return r.body.Write(b)
}

// maxResponseBytes bounds one tool result held in memory.
const maxResponseBytes = 4 << 20

// toolError is the text of a failed call: the code and the chain's message, as a Connect client sees
// them, except that an internal failure says only that.
func toolError(err error) string {
	code := connect.CodeOf(err)
	switch code {
	case connect.CodeInternal, connect.CodeUnknown, connect.CodeDataLoss:
		return "internal: internal error"
	}
	var ce *connect.Error
	if errors.As(err, &ce) && ce.Message() != "" {
		return code.String() + ": " + ce.Message()
	}
	return code.String()
}
