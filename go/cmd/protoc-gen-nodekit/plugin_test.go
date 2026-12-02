package main

import (
	"encoding/json"
	"errors"
	"go/format"
	"math"
	"reflect"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/pluginpb"

	authv1 "github.com/davcs86/homelab-node-kit/go/gen/nodekit/auth/v1"
)

const testFileName = "test/v1/test.proto"

func TestMethodWithoutAccessFails(t *testing.T) {
	m := method("NoAccess", "Empty", nil)
	_, err := run(t, testFile(m))
	if err == nil {
		t.Fatal("generation succeeded for a method without an access option")
	}
	if !strings.Contains(err.Error(), "test.v1.TestService.NoAccess") {
		t.Fatalf("error does not name the method: %v", err)
	}
}

func TestInvalidAccessFails(t *testing.T) {
	public := &authv1.Access{Rule: &authv1.Access_Public{Public: true}}
	service := &authv1.Access{Rule: &authv1.Access_Service{Service: true}}
	authenticated := &authv1.Access{Rule: &authv1.Access_Authenticated{Authenticated: true}}
	const bad = "test.v1.TestService.Bad"
	cases := map[string]struct {
		access *authv1.Access
		input  string
		tool   bool
		names  string // what the error must name
		want   string
	}{
		"empty rule":            {&authv1.Access{}, "Empty", false, bad, "exactly one of"},
		"public false":          {&authv1.Access{Rule: &authv1.Access_Public{Public: false}}, "Empty", false, bad, "public must be true"},
		"service false":         {&authv1.Access{Rule: &authv1.Access_Service{Service: false}}, "Empty", false, bad, "service must be true"},
		"authenticated false":   {&authv1.Access{Rule: &authv1.Access_Authenticated{Authenticated: false}}, "Empty", false, bad, "authenticated must be true"},
		"bad permission":        {perm("Report.Read"), "Empty", false, bad, `"<resource>:<action>"`},
		"empty permission":      {perm(""), "Empty", false, bad, `"<resource>:<action>"`},
		"resource on public":    {public, "ResourceRequest", false, bad, "needs a permission"},
		"two resource fields":   {perm("report:read"), "TwoResourcesRequest", false, bad, "more than one resource field"},
		"resource without type": {perm("report:read"), "UntypedResourceRequest", false, bad, "resource type"},
		"resource in nested message": {
			perm("report:read"), "NestedResourceRequest", false, "test.v1.Holder.report_id", "not a top-level field",
		},
		"resource on repeated field": {perm("report:read"), "RepeatedResourceRequest", false, bad, "singular string or integer"},
		"resource on message field":  {perm("report:read"), "MessageResourceRequest", false, bad, "singular string or integer"},
		"resource on bytes field":    {perm("report:read"), "BytesResourceRequest", false, bad, "singular string or integer"},
		"list type on public":        {&authv1.Access{Rule: public.Rule, ResourceType: "report"}, "Empty", false, bad, "resource_type needs a permission"},
		"list type on service":       {&authv1.Access{Rule: service.Rule, ResourceType: "report"}, "Empty", false, bad, "resource_type needs a permission"},
		"list type on authenticated": {&authv1.Access{Rule: authenticated.Rule, ResourceType: "report"}, "Empty", false, bad, "resource_type needs a permission"},
		"resource on authenticated":  {authenticated, "ResourceRequest", false, bad, "needs a permission"},
		"list type and field":        {listOf("report:read", "report"), "ResourceRequest", false, bad, "resource_type and a resource field"},
		"mcp tool on public":         {public, "Empty", true, bad, "MCP tool needs a permission"},
		"mcp tool on service":        {service, "Empty", true, bad, "MCP tool needs a permission"},
		"mcp tool on authenticated":  {authenticated, "Empty", true, bad, "MCP tool needs a permission"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := method("Bad", tc.input, tc.access)
			if tc.tool {
				m.Options = withTool(m.Options, "A tool.")
			}
			_, err := run(t, testFile(m))
			if err == nil {
				t.Fatal("generation succeeded")
			}
			if !strings.Contains(err.Error(), tc.names) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s or say %q", err, tc.names, tc.want)
			}
		})
	}
}

// The compilers refuse two rules; a request that carries them anyway must not keep only the last.
func TestTwoAccessRulesFail(t *testing.T) {
	var rules []byte
	rules = protowire.AppendTag(rules, 2, protowire.VarintType) // public
	rules = protowire.AppendVarint(rules, 1)
	rules = protowire.AppendTag(rules, 5, protowire.VarintType) // authenticated
	rules = protowire.AppendVarint(rules, 1)
	var raw []byte
	raw = protowire.AppendTag(raw, protowire.Number(authv1.E_Access.TypeDescriptor().Number()), protowire.BytesType)
	raw = protowire.AppendBytes(raw, rules)
	m := method("Bad", "Empty", nil)
	m.Options = &descriptorpb.MethodOptions{}
	m.Options.ProtoReflect().SetUnknown(raw)
	_, err := run(t, testFile(m))
	if err == nil {
		t.Fatal("generation succeeded with two access rules")
	}
	if !strings.Contains(err.Error(), "test.v1.TestService.Bad") || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("error %q does not name the method or say more than one", err)
	}
}

func TestPermissionConstantsGenerated(t *testing.T) {
	files, err := run(t, testFile(
		method("Read", "Empty", perm("report:read")),
		method("Write", "Empty", perm("report_item:write")),
		method("Status", "Empty", &authv1.Access{Rule: &authv1.Access_Public{Public: true}}),
		method("Purge", "Empty", &authv1.Access{Rule: &authv1.Access_Service{Service: true}}),
		method("Me", "Empty", &authv1.Access{Rule: &authv1.Access_Authenticated{Authenticated: true}}),
	))
	if err != nil {
		t.Fatal(err)
	}
	goSrc := files["test/v1/permissions.gen.go"]
	assertGofmt(t, goSrc)
	for _, want := range []string{
		"package testv1",
		`PermReportRead      = "report:read"`,
		`PermReportItemWrite = "report_item:write"`,
		`var Methods = map[string]rpc.MethodAccess{`,
		`"/test.v1.TestService/Read":   {Permission: PermReportRead},`,
		`"/test.v1.TestService/Write":  {Permission: PermReportItemWrite},`,
		`"/test.v1.TestService/Status": {Public: true},`,
		`"/test.v1.TestService/Purge":  {Service: true},`,
		`"/test.v1.TestService/Me":     {Authenticated: true},`,
		`_ "embed"`,
		"//go:embed mcp_tools.gen.json\nvar MCPTools []byte",
	} {
		if !strings.Contains(goSrc, want) {
			t.Errorf("permissions.gen.go lacks %q:\n%s", want, goSrc)
		}
	}
	ts := files["test/v1/permissions.gen.ts"]
	for _, want := range []string{
		`export const PermReportRead = "report:read";`,
		`export const PermReportItemWrite = "report_item:write";`,
	} {
		if !strings.Contains(ts, want) {
			t.Errorf("permissions.gen.ts lacks %q:\n%s", want, ts)
		}
	}
}

func TestEmitTSWritesOnlyTypeScript(t *testing.T) {
	files, err := runWith(t, "paths=source_relative,emit=ts", testFile(method("Read", "Empty", perm("report:read"))))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || !strings.Contains(files["test/v1/permissions.gen.ts"], `export const PermReportRead = "report:read";`) {
		t.Fatalf("emit=ts wrote %v", files)
	}
	if _, err := runWith(t, "paths=source_relative,emit=go", testFile(method("Read", "Empty", perm("report:read")))); err == nil {
		t.Fatal("an unknown emit value was accepted")
	}
}

func TestMCPToolSchemaFromMessage(t *testing.T) {
	m := method("CreateThing", "SampleRequest", perm("thing:write"))
	m.Options = withTool(m.Options, "Create a thing.")
	tool := onlyTool(t, m)
	if tool.Name != "create_thing" || tool.Description != "Create a thing." || tool.Method != "/test.v1.TestService/CreateThing" {
		t.Fatalf("unexpected tool header: %+v", tool)
	}
	want := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{"name", "when"},
		"properties": map[string]any{
			"name":  map[string]any{"type": "string", "minLength": float64(1)},
			"count": map[string]any{"type": "integer", "minimum": float64(math.MinInt64), "maximum": float64(math.MaxInt64)},
			"size":  map[string]any{"type": "integer", "minimum": float64(0), "maximum": float64(math.MaxUint32)},
			"ratio": map[string]any{"type": "number"},
			"on":    map[string]any{"type": "boolean"},
			"data":  map[string]any{"type": "string", "contentEncoding": "base64"},
			"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"kind":  map[string]any{"type": "string", "enum": []any{"KIND_UNSPECIFIED", "KIND_A"}},
			"when":  map[string]any{"type": "string", "format": "date-time"},
			"labels": map[string]any{
				"type": "object", "additionalProperties": map[string]any{"type": "string"},
			},
			"innerItem": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
			},
		},
	}
	if !reflect.DeepEqual(tool.InputSchema, want) {
		got, _ := json.MarshalIndent(tool.InputSchema, "", "  ")
		t.Fatalf("input_schema mismatch, got:\n%s", got)
	}
}

type genTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Method      string         `json:"method"`
	InputSchema map[string]any `json:"input_schema"`
}

// onlyTool generates a file holding m and returns its one MCP tool.
func onlyTool(t *testing.T, m *descriptorpb.MethodDescriptorProto) genTool {
	t.Helper()
	files, err := run(t, testFile(m))
	if err != nil {
		t.Fatal(err)
	}
	var tools []genTool
	if err := json.Unmarshal([]byte(files["test/v1/mcp_tools.gen.json"]), &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 {
		t.Fatalf("got %d tools, want 1", len(tools))
	}
	return tools[0]
}

// TestMCPToolSchemaCarriesValidateRules: the input schema states the bounds, sizes, choices and oneof
// exclusivity that protovalidate and protojson enforce, and requires a field whose zero value they refuse.
func TestMCPToolSchemaCarriesValidateRules(t *testing.T) {
	m := method("Find", "BoundedRequest", perm("thing:read"))
	m.Options = withTool(m.Options, "Find things.")
	got := onlyTool(t, m).InputSchema
	n := func(v float64) any { return v }
	int32s := func(extra map[string]any) map[string]any {
		s := map[string]any{"type": "integer", "minimum": n(math.MinInt32), "maximum": n(math.MaxInt32)}
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	want := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{"limit", "title", "email", "ratio", "tags", "kind", "flag", "amount", "code"},
		"properties": map[string]any{
			"limit":   int32s(map[string]any{"minimum": n(1), "maximum": n(100)}),
			"title":   map[string]any{"type": "string", "minLength": n(1), "maxLength": n(200)},
			"note":    map[string]any{"type": "string", "maxLength": n(10), "enum": []any{"", "a", "b"}},
			"email":   map[string]any{"type": "string", "format": "email"},
			"ratio":   map[string]any{"type": "number", "exclusiveMinimum": n(0), "exclusiveMaximum": n(1)},
			"outside": int32s(map[string]any{"anyOf": []any{map[string]any{"exclusiveMinimum": n(10)}, map[string]any{"exclusiveMaximum": n(5)}}}),
			"tags": map[string]any{
				"type": "array", "minItems": n(1), "maxItems": n(5), "uniqueItems": true,
				"items": map[string]any{"type": "string", "minLength": n(1)},
			},
			"kind":    map[string]any{"type": "string", "enum": []any{"KIND_A"}},
			"flag":    map[string]any{"type": "boolean", "const": true},
			"amount":  int32s(map[string]any{"not": map[string]any{"const": n(0)}}),
			"lenient": int32s(nil),
			"opt":     int32s(map[string]any{"minimum": n(5)}),
			"code":    map[string]any{"type": "string", "not": map[string]any{"enum": []any{""}}},
			"a":       map[string]any{"type": "string"},
			"b":       int32s(nil),
		},
		"allOf": []any{
			map[string]any{"not": map[string]any{"anyOf": []any{map[string]any{"required": []any{"a", "b"}}}}},
			map[string]any{"anyOf": []any{map[string]any{"required": []any{"a"}}, map[string]any{"required": []any{"b"}}}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		b, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("input_schema mismatch, got:\n%s", b)
	}
}

func TestMCPToolMustBeUnaryWithDescription(t *testing.T) {
	stream := method("Watch", "Empty", perm("report:read"))
	stream.Options = withTool(stream.Options, "Watch reports.")
	stream.ServerStreaming = proto.Bool(true)
	blank := method("Bad", "Empty", perm("report:read"))
	blank.Options = withTool(blank.Options, "  ")
	for want, m := range map[string]*descriptorpb.MethodDescriptorProto{"unary": stream, "description": blank} {
		_, err := run(t, testFile(m))
		if err == nil || !strings.Contains(err.Error(), "test.v1.TestService."+m.GetName()) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v", m.GetName(), err)
		}
	}
}

func TestResourceFieldRecorded(t *testing.T) {
	files, err := run(t, testFile(method("Read", "ResourceRequest", perm("report:read"))))
	if err != nil {
		t.Fatal(err)
	}
	want := `"/test.v1.TestService/Read": {Permission: PermReportRead, ResourceType: "report", ResourceField: "report_id"},`
	if !strings.Contains(files["test/v1/permissions.gen.go"], want) {
		t.Fatalf("permissions.gen.go lacks %q:\n%s", want, files["test/v1/permissions.gen.go"])
	}
}

func TestListResourceTypeRecorded(t *testing.T) {
	files, err := run(t, testFile(method("List", "Empty", listOf("report:read", "report"))))
	if err != nil {
		t.Fatal(err)
	}
	want := `"/test.v1.TestService/List": {Permission: PermReportRead, ResourceType: "report"},`
	if !strings.Contains(files["test/v1/permissions.gen.go"], want) {
		t.Fatalf("permissions.gen.go lacks %q:\n%s", want, files["test/v1/permissions.gen.go"])
	}
}

// run feeds one file plus its imports to the plugin, serialized as protoc sends them, and returns the
// generated files by name.
func run(t *testing.T, f *descriptorpb.FileDescriptorProto) (map[string]string, error) {
	t.Helper()
	return runWith(t, "paths=source_relative", f)
}

func runWith(t *testing.T, param string, f *descriptorpb.FileDescriptorProto) (map[string]string, error) {
	t.Helper()
	req := &pluginpb.CodeGeneratorRequest{FileToGenerate: []string{f.GetName()}, Parameter: proto.String(param)}
	seen := map[string]bool{}
	var add func(fd protoreflect.FileDescriptor)
	add = func(fd protoreflect.FileDescriptor) {
		if seen[fd.Path()] {
			return
		}
		seen[fd.Path()] = true
		for i := range fd.Imports().Len() {
			add(fd.Imports().Get(i).FileDescriptor)
		}
		req.ProtoFile = append(req.ProtoFile, protodesc.ToFileDescriptorProto(fd))
	}
	add(authv1.File_nodekit_auth_v1_options_proto)
	add(validate.File_buf_validate_validate_proto)
	add(timestamppb.File_google_protobuf_timestamp_proto)
	req.ProtoFile = append(req.ProtoFile, f)
	in, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp := respond(in)
	if resp.Error != nil {
		return nil, errors.New(resp.GetError())
	}
	out := map[string]string{}
	for _, file := range resp.File {
		out[file.GetName()] = file.GetContent()
	}
	return out, nil
}

func testFile(methods ...*descriptorpb.MethodDescriptorProto) *descriptorpb.FileDescriptorProto {
	str := descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
	int32t := descriptorpb.FieldDescriptorProto_TYPE_INT32.Enum()
	resourceOpt := func(typ string) *descriptorpb.FieldOptions {
		o := &descriptorpb.FieldOptions{}
		proto.SetExtension(o, authv1.E_Resource, &authv1.Resource{Type: typ})
		return o
	}
	required := &descriptorpb.FieldOptions{}
	proto.SetExtension(required, validate.E_Field, &validate.FieldRules{Required: proto.Bool(true)})
	f := &descriptorpb.FileDescriptorProto{
		Name:       proto.String(testFileName),
		Package:    proto.String("test.v1"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"nodekit/auth/v1/options.proto", "buf/validate/validate.proto", "google/protobuf/timestamp.proto"},
		Options:    &descriptorpb.FileOptions{GoPackage: proto.String("example.com/gen/test/v1;testv1")},
		EnumType: []*descriptorpb.EnumDescriptorProto{{
			Name: proto.String("Kind"),
			Value: []*descriptorpb.EnumValueDescriptorProto{
				{Name: proto.String("KIND_UNSPECIFIED"), Number: proto.Int32(0)},
				{Name: proto.String("KIND_A"), Number: proto.Int32(1)},
			},
		}},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Empty")},
			{Name: proto.String("Inner"), Field: []*descriptorpb.FieldDescriptorProto{field("id", 1, str, "")}},
			{Name: proto.String("ResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("report_id", 1, str, ""), resourceOpt("report")),
			}},
			{Name: proto.String("TwoResourcesRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("a_id", 1, str, ""), resourceOpt("a")),
				withOpts(field("b_id", 2, str, ""), resourceOpt("b")),
			}},
			{Name: proto.String("UntypedResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("a_id", 1, str, ""), resourceOpt("")),
			}},
			{Name: proto.String("Holder"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("report_id", 1, str, ""), resourceOpt("report")),
			}},
			{Name: proto.String("NestedResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				field("holder", 1, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), ".test.v1.Holder"),
			}},
			{Name: proto.String("RepeatedResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(repeated(field("report_ids", 1, str, "")), resourceOpt("report")),
			}},
			{Name: proto.String("MessageResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("inner", 1, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), ".test.v1.Inner"), resourceOpt("report")),
			}},
			{Name: proto.String("BytesResourceRequest"), Field: []*descriptorpb.FieldDescriptorProto{
				withOpts(field("report_id", 1, descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(), ""), resourceOpt("report")),
			}},
			{
				Name: proto.String("BoundedRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{
					withOpts(field("limit", 1, int32t, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_Int32{Int32: &validate.Int32Rules{
						GreaterThan: &validate.Int32Rules_Gte{Gte: 1}, LessThan: &validate.Int32Rules_Lte{Lte: 100}}}})),
					withOpts(field("title", 2, str, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_String_{String_: &validate.StringRules{
						MinLen: proto.Uint64(1), MaxLen: proto.Uint64(200)}}})),
					withOpts(field("note", 3, str, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_String_{String_: &validate.StringRules{
						MaxLen: proto.Uint64(10), In: []string{"", "a", "b"}}}})),
					withOpts(field("email", 4, str, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_String_{String_: &validate.StringRules{
						WellKnown: &validate.StringRules_Email{Email: true}}}})),
					withOpts(field("ratio", 5, descriptorpb.FieldDescriptorProto_TYPE_DOUBLE.Enum(), ""), rules(&validate.FieldRules{Type: &validate.FieldRules_Double{Double: &validate.DoubleRules{
						GreaterThan: &validate.DoubleRules_Gt{Gt: 0}, LessThan: &validate.DoubleRules_Lt{Lt: 1}}}})),
					withOpts(field("outside", 6, int32t, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_Int32{Int32: &validate.Int32Rules{
						GreaterThan: &validate.Int32Rules_Gt{Gt: 10}, LessThan: &validate.Int32Rules_Lt{Lt: 5}}}})),
					withOpts(repeated(field("tags", 7, str, "")), rules(&validate.FieldRules{Type: &validate.FieldRules_Repeated{Repeated: &validate.RepeatedRules{
						MinItems: proto.Uint64(1), MaxItems: proto.Uint64(5), Unique: proto.Bool(true),
						Items: &validate.FieldRules{Type: &validate.FieldRules_String_{String_: &validate.StringRules{MinLen: proto.Uint64(1)}}}}}})),
					withOpts(field("kind", 8, descriptorpb.FieldDescriptorProto_TYPE_ENUM.Enum(), ".test.v1.Kind"), rules(&validate.FieldRules{Type: &validate.FieldRules_Enum{Enum: &validate.EnumRules{In: []int32{1}}}})),
					withOpts(field("flag", 9, descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(), ""), rules(&validate.FieldRules{Required: proto.Bool(true)})),
					withOpts(field("amount", 10, int32t, ""), rules(&validate.FieldRules{Required: proto.Bool(true)})),
					withOpts(field("lenient", 11, int32t, ""), rules(&validate.FieldRules{Ignore: validate.Ignore_IGNORE_IF_ZERO_VALUE.Enum(),
						Type: &validate.FieldRules_Int32{Int32: &validate.Int32Rules{GreaterThan: &validate.Int32Rules_Gte{Gte: 5}}}})),
					optional(withOpts(field("opt", 12, int32t, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_Int32{Int32: &validate.Int32Rules{
						GreaterThan: &validate.Int32Rules_Gte{Gte: 5}}}})), 1),
					withOpts(field("code", 15, str, ""), rules(&validate.FieldRules{Type: &validate.FieldRules_String_{String_: &validate.StringRules{
						NotIn: []string{""}}}})),
					inOneof(field("a", 13, str, ""), 0),
					inOneof(field("b", 14, int32t, ""), 0),
				},
				OneofDecl: []*descriptorpb.OneofDescriptorProto{
					{Name: proto.String("choice"), Options: oneofRequired()},
					{Name: proto.String("_opt")},
				},
			},
			{
				Name: proto.String("SampleRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{
					withOpts(field("name", 1, str, ""), required),
					field("count", 2, descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(), ""),
					field("size", 3, descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum(), ""),
					field("ratio", 4, descriptorpb.FieldDescriptorProto_TYPE_DOUBLE.Enum(), ""),
					field("on", 5, descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(), ""),
					field("data", 6, descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(), ""),
					repeated(field("tags", 7, str, "")),
					field("kind", 8, descriptorpb.FieldDescriptorProto_TYPE_ENUM.Enum(), ".test.v1.Kind"),
					withOpts(field("when", 9, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), ".google.protobuf.Timestamp"), required),
					repeated(field("labels", 10, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), ".test.v1.SampleRequest.LabelsEntry")),
					field("inner_item", 11, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), ".test.v1.Inner"),
				},
				NestedType: []*descriptorpb.DescriptorProto{{
					Name:    proto.String("LabelsEntry"),
					Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
					Field:   []*descriptorpb.FieldDescriptorProto{field("key", 1, str, ""), field("value", 2, str, "")},
				}},
			},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("TestService"), Method: methods}},
	}
	keepReachable(f)
	return f
}

// keepReachable drops the fixture messages no method reaches, as the plugin rejects resource options on them.
func keepReachable(f *descriptorpb.FileDescriptorProto) {
	byName := map[string]*descriptorpb.DescriptorProto{}
	for _, m := range f.MessageType {
		byName[".test.v1."+m.GetName()] = m
	}
	keep := map[string]bool{}
	var visit func(name string)
	visit = func(name string) {
		m, ok := byName[name]
		if !ok || keep[name] {
			return
		}
		keep[name] = true
		for _, fld := range m.Field {
			visit(fld.GetTypeName())
		}
	}
	for _, m := range f.Service[0].Method {
		visit(m.GetInputType())
		visit(m.GetOutputType())
	}
	var msgs []*descriptorpb.DescriptorProto
	for _, m := range f.MessageType {
		if keep[".test.v1."+m.GetName()] {
			msgs = append(msgs, m)
		}
	}
	f.MessageType = msgs
}

func method(name, input string, access *authv1.Access) *descriptorpb.MethodDescriptorProto {
	m := &descriptorpb.MethodDescriptorProto{
		Name:       proto.String(name),
		InputType:  proto.String(".test.v1." + input),
		OutputType: proto.String(".test.v1.Empty"),
	}
	if access != nil {
		m.Options = &descriptorpb.MethodOptions{}
		proto.SetExtension(m.Options, authv1.E_Access, access)
	}
	return m
}

func withTool(o *descriptorpb.MethodOptions, description string) *descriptorpb.MethodOptions {
	if o == nil {
		o = &descriptorpb.MethodOptions{}
	}
	proto.SetExtension(o, authv1.E_McpTool, &authv1.McpTool{Description: description})
	return o
}

func perm(p string) *authv1.Access {
	return &authv1.Access{Rule: &authv1.Access_Permission{Permission: p}}
}

func listOf(p, resourceType string) *authv1.Access {
	return &authv1.Access{Rule: &authv1.Access_Permission{Permission: p}, ResourceType: resourceType}
}

func field(name string, num int32, typ *descriptorpb.FieldDescriptorProto_Type, typeName string) *descriptorpb.FieldDescriptorProto {
	f := &descriptorpb.FieldDescriptorProto{
		Name:     proto.String(name),
		JsonName: proto.String(jsonName(name)),
		Number:   proto.Int32(num),
		Type:     typ,
		Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
	}
	if typeName != "" {
		f.TypeName = proto.String(typeName)
	}
	return f
}

func jsonName(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	return strings.Join(parts, "")
}

func rules(r *validate.FieldRules) *descriptorpb.FieldOptions {
	o := &descriptorpb.FieldOptions{}
	proto.SetExtension(o, validate.E_Field, r)
	return o
}

func oneofRequired() *descriptorpb.OneofOptions {
	o := &descriptorpb.OneofOptions{}
	proto.SetExtension(o, validate.E_Oneof, &validate.OneofRules{Required: proto.Bool(true)})
	return o
}

func inOneof(f *descriptorpb.FieldDescriptorProto, index int32) *descriptorpb.FieldDescriptorProto {
	f.OneofIndex = proto.Int32(index)
	return f
}

// optional makes f a proto3 optional field, whose synthetic oneof is at index.
func optional(f *descriptorpb.FieldDescriptorProto, index int32) *descriptorpb.FieldDescriptorProto {
	f.Proto3Optional = proto.Bool(true)
	return inOneof(f, index)
}

func repeated(f *descriptorpb.FieldDescriptorProto) *descriptorpb.FieldDescriptorProto {
	f.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	return f
}

func withOpts(f *descriptorpb.FieldDescriptorProto, o *descriptorpb.FieldOptions) *descriptorpb.FieldDescriptorProto {
	f.Options = o
	return f
}

func assertGofmt(t *testing.T, src string) {
	t.Helper()
	formatted, err := format.Source([]byte(src))
	if err != nil {
		t.Fatalf("generated Go does not parse: %v\n%s", err, src)
	}
	if string(formatted) != src {
		t.Fatalf("generated Go is not gofmt-clean:\n%s", src)
	}
}
