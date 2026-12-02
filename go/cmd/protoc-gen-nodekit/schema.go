package main

import (
	"fmt"
	"strings"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// inputSchema returns the JSON Schema of a request message as protojson reads it.
// A field is required when its protovalidate rules say so.
func inputSchema(m *protogen.Message) (map[string]any, error) {
	return messageSchema(m, nil)
}

func messageSchema(m *protogen.Message, parents []protoreflect.FullName) (map[string]any, error) {
	for _, p := range parents {
		if p == m.Desc.FullName() {
			return nil, fmt.Errorf("message %s is recursive, which a tool input cannot be", m.Desc.FullName())
		}
	}
	parents = append(parents, m.Desc.FullName())
	props := map[string]any{}
	var required []any
	for _, f := range m.Fields {
		s, err := fieldSchema(f, parents)
		if err != nil {
			return nil, err
		}
		if c := commentText(f.Comments.Leading); c != "" {
			s["description"] = c
		}
		props[f.Desc.JSONName()] = s
		if rules, _ := proto.GetExtension(f.Desc.Options(), validate.E_Field).(*validate.FieldRules); rules.GetRequired() {
			required = append(required, f.Desc.JSONName())
		}
	}
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s, nil
}

func fieldSchema(f *protogen.Field, parents []protoreflect.FullName) (map[string]any, error) {
	if f.Desc.IsMap() {
		v, err := singularSchema(f.Message.Fields[1], parents)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "object", "additionalProperties": v}, nil
	}
	s, err := singularSchema(f, parents)
	if err != nil {
		return nil, err
	}
	if f.Desc.IsList() {
		return map[string]any{"type": "array", "items": s}, nil
	}
	return s, nil
}

func singularSchema(f *protogen.Field, parents []protoreflect.FullName) (map[string]any, error) {
	switch f.Desc.Kind() {
	case protoreflect.BoolKind:
		return map[string]any{"type": "boolean"}, nil
	case protoreflect.StringKind:
		return map[string]any{"type": "string"}, nil
	case protoreflect.BytesKind:
		return map[string]any{"type": "string", "contentEncoding": "base64"}, nil
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return map[string]any{"type": "integer"}, nil
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return map[string]any{"type": "integer", "minimum": 0}, nil
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return map[string]any{"type": "number"}, nil
	case protoreflect.EnumKind:
		var names []any
		for _, v := range f.Enum.Values {
			names = append(names, string(v.Desc.Name()))
		}
		return map[string]any{"type": "string", "enum": names}, nil
	case protoreflect.MessageKind:
		switch name := f.Message.Desc.FullName(); {
		case name == "google.protobuf.Timestamp":
			return map[string]any{"type": "string", "format": "date-time"}, nil
		case name == "google.protobuf.Duration":
			return map[string]any{"type": "string", "pattern": `^-?[0-9]+(\.[0-9]{1,9})?s$`}, nil
		case name.Parent() == "google.protobuf":
			return nil, fmt.Errorf("field %s: %s is not supported in a tool input", f.Desc.FullName(), name)
		}
		return messageSchema(f.Message, parents)
	}
	return nil, fmt.Errorf("field %s: kind %s is not supported in a tool input", f.Desc.FullName(), f.Desc.Kind())
}

func commentText(c protogen.Comments) string {
	lines := strings.Split(strings.TrimSpace(string(c)), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.Join(lines, " ")
}
