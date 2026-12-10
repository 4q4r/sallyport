package toolargs

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/4q4r/sallyport/internal/contract"
)

type fieldSpec struct {
	kind                 string
	required             bool
	def                  any
	min, max             float64
	minLength, maxLength int
	multipleOf           int64
	pattern              string
	enum                 []string
	normalize            string
	unsigned             bool
	integerMax           *int64
	exactContent         bool
}
type toolSpec struct {
	source string
	name   contract.ToolName
	args   RDPArguments
	fields map[string]fieldSpec
}

func (f fieldSpec) validate(v any) (any, error) {
	bad := func(message string) (any, error) { return nil, errors.New(message) }
	switch f.kind {
	case "string":
		s, ok := v.(string)
		if !ok {
			return bad("expected string")
		}
		length := utf8.RuneCountInString(s)
		if length < f.minLength || length > f.maxLength {
			return bad("string outside Unicode code point length bound")
		}
		if f.normalize == "upper" {
			for _, c := range s {
				if c > 0x7f {
					return bad("expected ASCII enum value")
				}
			}
			s = strings.ToUpper(s)
		}
		if f.minLength > 0 && !f.exactContent && strings.TrimSpace(s) == "" {
			return bad("expected nonempty string")
		}
		if len(f.enum) > 0 {
			found := false
			for _, e := range f.enum {
				found = found || s == e
			}
			if !found {
				return bad("unsupported enum value")
			}
		}
		switch f.pattern {
		case "handle":
			if !opaque(s) {
				return bad("expected 32 lowercase hex characters")
			}
		case "registered":
			if !registered(s) {
				return bad("expected 1..128 ascii identifier")
			}
		case "cursor":
			for _, c := range s {
				if c < 0x21 || c > 0x7e {
					return bad("expected opaque ascii cursor")
				}
			}
		case "digest":
			if len(s) != 64 || !lowerHex(s) {
				return bad("expected 64 lowercase hex characters")
			}
		}
		return s, nil
	case "boolean":
		b, ok := v.(bool)
		if !ok {
			return bad("expected boolean")
		}
		return b, nil
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return bad("expected integer")
		}
		s, ok := decimalInteger(string(n))
		if !ok {
			return bad("expected bounded mathematical integer")
		}
		if f.unsigned {
			u, err := strconv.ParseUint(s, 10, 64)
			if err != nil || u == 0 || strconv.IntSize == 32 && u > math.MaxUint32 {
				return bad("handle outside native unsigned range")
			}
			return json.Number(s), nil
		}
		i, err := strconv.ParseInt(s, 10, 64)
		if err != nil || float64(i) < f.min || float64(i) > f.max {
			return bad("integer outside allowed range")
		}
		if f.integerMax != nil && i > *f.integerMax {
			return bad("integer outside allowed range")
		}
		return json.Number(s), nil
	case "number":
		n, ok := v.(json.Number)
		if !ok {
			return bad("expected finite number")
		}
		x, err := strconv.ParseFloat(string(n), 64)
		if err != nil || math.IsNaN(x) || math.IsInf(x, 0) || x < f.min || x > f.max {
			return bad("number outside allowed range")
		}
		return x, nil
	case "array":
		x, ok := v.([]any)
		if !ok || len(x) < 1 || len(x) > int(f.max) {
			return bad("expected bounded nonempty array")
		}
		seen := map[string]bool{}
		for _, item := range x {
			s, ok := item.(string)
			if !ok || !opaque(s) || seen[s] {
				return bad("expected unique ordered handles")
			}
			seen[s] = true
		}
		return x, nil
	}
	return bad("unsupported field specification")
}

func registered(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
func lowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func wireName(s string) string {
	var b strings.Builder
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			if i > 0 && (s[i-1] >= 'a' && s[i-1] <= 'z' || i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z') {
				b.WriteByte('_')
			}
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

// walkArguments is the single flattening contract for both decoded and directly
// constructed values. Optional presence is independent of a zero/false value.
func walkArguments(v reflect.Value, prefix string, optional, present bool, visit func(string, reflect.Value, bool, bool)) {
	if v.Kind() != reflect.Struct {
		visit(prefix, v, optional, present)
		return
	}
	if p := v.FieldByName("Present"); p.IsValid() {
		walkArguments(v.FieldByName("Value"), prefix, true, p.Bool() && present, visit)
		return
	}
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		name := wireName(f.Name)
		child := v.Field(i)
		switch f.Name {
		case "Point", "Region", "List":
			name = ""
		case "Start":
			name = "start"
		}
		if prefix != "" && name != "" {
			name = prefix + "_" + name
		} else if name == "" {
			name = prefix
		}
		walkArguments(child, name, optional, present, visit)
	}
}

func rawValue(v reflect.Value) any {
	switch v.Kind() {
	case reflect.String:
		return v.String()
	case reflect.Bool:
		return v.Bool()
	case reflect.Int32, reflect.Int64, reflect.Int:
		return json.Number(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint16, reflect.Uint64, reflect.Uint32:
		return json.Number(strconv.FormatUint(v.Uint(), 10))
	case reflect.Float64:
		return json.Number(strconv.FormatFloat(v.Float(), 'g', -1, 64))
	}
	return nil
}

func schemaFor(name contract.ToolName, limits contract.Limits) (map[string]any, error) {
	isUploadChunk := name == "ssh_upload_chunk" || name == "rdp_upload_chunk"
	if isUploadChunk && limits.Input.ChunkBytes <= 0 {
		return nil, argError("data_base64", "invalid effective chunk policy")
	}
	spec, ok := specifications(limits)[name]
	if !ok {
		return nil, argError("name", "unknown tool")
	}
	properties := map[string]any{}
	required := []string{}
	for name, f := range spec.fields {
		p := map[string]any{"type": f.kind}
		if f.kind == "integer" || f.kind == "number" {
			p["minimum"] = f.min
			p["maximum"] = f.max
		}
		if f.integerMax != nil {
			p["maximum"] = *f.integerMax
		}
		if f.multipleOf > 0 {
			p["multipleOf"] = f.multipleOf
		}
		if f.unsigned {
			p["minimum"] = 1
			if strconv.IntSize == 32 {
				p["maximum"] = json.Number("4294967295")
			} else {
				p["maximum"] = json.Number("18446744073709551615")
			}
		}
		if f.kind == "string" {
			p["minLength"] = f.minLength
			p["maxLength"] = f.maxLength
			if f.minLength > 0 && !f.exactContent {
				p["allOf"] = []any{map[string]any{"pattern": nonBlankStringPattern}}
			}
		}
		if f.def != nil {
			p["default"] = f.def
		}
		if len(f.enum) > 0 {
			if f.normalize == "upper" {
				p["pattern"] = caseInsensitiveEnumPattern(f.enum)
			} else {
				p["enum"] = f.enum
			}
		}
		switch f.pattern {
		case "handle":
			p["pattern"] = "^[0-9a-f]{32}$"
		case "registered":
			p["pattern"] = "^[A-Za-z0-9_-]{1,128}$"
		case "cursor":
			p["pattern"] = "^[!-~]{0,192}$"
		case "digest":
			p["pattern"] = "^[0-9a-f]{64}$"
		case "base64":
			p["pattern"] = base64ShapePattern
			maxDecodedBytes := int64(f.maxLength/4) * 3
			if isUploadChunk && maxDecodedBytes > limits.Input.ChunkBytes {
				// Only the longest quartet-aligned string can exceed the decoded cap.
				padding := int(maxDecodedBytes - limits.Input.ChunkBytes)
				p["if"] = map[string]any{"minLength": f.maxLength}
				p["then"] = map[string]any{"pattern": strings.Repeat("=", padding) + "$"}
			}
		}
		if f.kind == "array" {
			p["items"] = map[string]any{"type": "string", "pattern": "^[0-9a-f]{32}$"}
			p["minItems"] = 1
			p["maxItems"] = f.max
			p["uniqueItems"] = true
		}
		properties[name] = p
		if f.required {
			required = append(required, name)
		}
	}
	sortStrings(required)
	result := map[string]any{"type": "object", "additionalProperties": false, "properties": properties, "required": required}
	if clauses := schemaConstraints(spec); len(clauses) > 0 {
		result["allOf"] = clauses
	}
	return result, nil
}

const nonBlankStringPattern = "[^\\x09-\\x0D\\x20\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]"

// The schema checks the standard padded alphabet and layout. canonicalBase64
// remains authoritative for strict pad-bit canonicality and decoded-size limits.
const base64ShapePattern = "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"

func caseInsensitiveEnumPattern(values []string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		var b strings.Builder
		for _, r := range value {
			switch {
			case r >= 'a' && r <= 'z':
				b.WriteByte('[')
				b.WriteRune(r)
				b.WriteRune(r - 'a' + 'A')
				b.WriteByte(']')
			case r >= 'A' && r <= 'Z':
				b.WriteByte('[')
				b.WriteRune(r - 'A' + 'a')
				b.WriteRune(r)
				b.WriteByte(']')
			default:
				if strings.ContainsRune(`\.^$|?*+()[]{}-`, r) {
					b.WriteByte('\\')
				}
				b.WriteRune(r)
			}
		}
		parts = append(parts, b.String())
	}
	return "^(?:" + strings.Join(parts, "|") + ")$"
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
