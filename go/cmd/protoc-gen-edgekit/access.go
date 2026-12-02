package main

import (
	"fmt"
	"regexp"
	"strings"

	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	authv1 "github.com/davcs86/homelab-node-kit/go/gen/edgekit/auth/v1"
	"github.com/davcs86/homelab-node-kit/go/rpc"
)

var resourceKinds = map[protoreflect.Kind]bool{
	protoreflect.StringKind: true,
	protoreflect.Int32Kind:  true, protoreflect.Sint32Kind: true, protoreflect.Sfixed32Kind: true,
	protoreflect.Int64Kind: true, protoreflect.Sint64Kind: true, protoreflect.Sfixed64Kind: true,
	protoreflect.Uint32Kind: true, protoreflect.Fixed32Kind: true,
	protoreflect.Uint64Kind: true, protoreflect.Fixed64Kind: true,
}

// checkResourcePlacement fails on a resource option the generator would not read:
// one on a field that is not a top-level field of some method's input.
func checkResourcePlacement(files []*protogen.File) error {
	inputs := map[protoreflect.FullName]bool{}
	for _, f := range files {
		for _, svc := range f.Services {
			for _, m := range svc.Methods {
				inputs[m.Input.Desc.FullName()] = true
			}
		}
	}
	var walk func(msgs []*protogen.Message) error
	walk = func(msgs []*protogen.Message) error {
		for _, msg := range msgs {
			for _, fld := range msg.Fields {
				if proto.HasExtension(fld.Desc.Options(), authv1.E_Resource) && !inputs[msg.Desc.FullName()] {
					return fmt.Errorf("%s: resource option on a field that is not a top-level field of a method input", fld.Desc.FullName())
				}
			}
			if err := walk(msg.Messages); err != nil {
				return err
			}
		}
		return nil
	}
	for _, f := range files {
		if !f.Generate {
			continue
		}
		if err := walk(f.Messages); err != nil {
			return err
		}
	}
	return nil
}

var permissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`)

// methodAccess reads and checks a method's edgekit options.
func methodAccess(m *protogen.Method) (rpc.MethodAccess, error) {
	var a rpc.MethodAccess
	name := m.Desc.FullName()
	opts := m.Desc.Options()
	access, _ := proto.GetExtension(opts, authv1.E_Access).(*authv1.Access)
	if access == nil {
		return a, fmt.Errorf("%s: no (edgekit.auth.v1.access) option; set exactly one of permission, public or service", name)
	}
	switch rule := access.GetRule().(type) {
	case *authv1.Access_Permission:
		if !permissionPattern.MatchString(rule.Permission) {
			return a, fmt.Errorf(`%s: permission %q must be "<resource>:<action>" in lower case`, name, rule.Permission)
		}
		a.Permission = rule.Permission
	case *authv1.Access_Public:
		if !rule.Public {
			return a, fmt.Errorf("%s: public must be true when set", name)
		}
		a.Public = true
	case *authv1.Access_Service:
		if !rule.Service {
			return a, fmt.Errorf("%s: service must be true when set", name)
		}
		a.Service = true
	default:
		return a, fmt.Errorf("%s: option (edgekit.auth.v1.access) must set exactly one of permission, public or service", name)
	}

	if rt := access.GetResourceType(); rt != "" {
		if a.Permission == "" {
			return a, fmt.Errorf("%s: resource_type needs a permission rule, not public or service", name)
		}
		a.ResourceType = rt
	}

	for _, f := range m.Input.Fields {
		res, _ := proto.GetExtension(f.Desc.Options(), authv1.E_Resource).(*authv1.Resource)
		if res == nil {
			continue
		}
		switch {
		case access.GetResourceType() != "":
			return a, fmt.Errorf("%s: resource_type and a resource field (%s) are both set; the field already names the type", name, f.Desc.Name())
		case a.ResourceField != "":
			return a, fmt.Errorf("%s: request has more than one resource field (%s, %s)", name, a.ResourceField, f.Desc.Name())
		case res.GetType() == "":
			return a, fmt.Errorf("%s: field %s needs a resource type", name, f.Desc.Name())
		case a.Permission == "":
			return a, fmt.Errorf("%s: field %s marks a resource, which needs a permission rule", name, f.Desc.Name())
		case f.Desc.IsList() || f.Desc.IsMap() || !resourceKinds[f.Desc.Kind()]:
			return a, fmt.Errorf("%s: resource field %s must be a singular string or integer field", name, f.Desc.Name())
		}
		a.ResourceType, a.ResourceField = res.GetType(), string(f.Desc.Name())
	}

	tool, _ := proto.GetExtension(opts, authv1.E_McpTool).(*authv1.McpTool)
	if tool != nil {
		if m.Desc.IsStreamingClient() || m.Desc.IsStreamingServer() {
			return a, fmt.Errorf("%s: an MCP tool must be a unary method", name)
		}
		if a.Permission == "" {
			return a, fmt.Errorf("%s: an MCP tool needs a permission rule, not public or service", name)
		}
		if strings.TrimSpace(tool.GetDescription()) == "" {
			return a, fmt.Errorf("%s: an MCP tool needs a description", name)
		}
		a.MCPTool = true
	}
	return a, nil
}

func toolDescription(m *protogen.Method) string {
	tool, _ := proto.GetExtension(m.Desc.Options(), authv1.E_McpTool).(*authv1.McpTool)
	return strings.TrimSpace(tool.GetDescription())
}

// permConst names the constant for a permission: "report_item:write" becomes PermReportItemWrite.
func permConst(permission string) string {
	var b strings.Builder
	b.WriteString("Perm")
	for _, part := range strings.FieldsFunc(permission, func(r rune) bool { return r == ':' || r == '_' }) {
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}
