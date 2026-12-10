package toolargs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/4q4r/sallyport/internal/contract"
)

// strictObject checks size before parsing, checks exact names before decoding
// values, and retains numbers as decimal text. It never merges object members.
func strictObject(raw []byte, spec toolSpec, limits contract.Limits) (map[string]any, error) {
	if limits.MaxArgumentBytes <= 0 || int64(len(raw)) > limits.MaxArgumentBytes {
		return nil, argError("arguments", "argument byte ceiling exceeded")
	}
	if !utf8.Valid(raw) || !validSurrogates(raw) {
		return nil, argError("arguments", "invalid unicode")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, argError("arguments", "expected one flat object")
	}
	values := make(map[string]any)
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil, argError("arguments", "invalid json member")
		}
		key, ok := token.(string)
		if !ok {
			return nil, argError("arguments", "invalid json name")
		}
		if _, ok = values[key]; ok {
			return nil, argError("arguments", "duplicate property")
		}
		if _, ok = spec.fields[key]; !ok {
			if key == "timeout" && spec.source == "Shell" {
				return nil, argError("timeout", "use timeout_seconds")
			}
			if key == "timeout" && spec.source == "PortCheck" {
				return nil, argError("timeout", "use connect_timeout_seconds")
			}
			return nil, argError("arguments", fmt.Sprintf("unknown property %q", key))
		}
		var value any
		if err = d.Decode(&value); err != nil {
			return nil, argError(key, "invalid json value")
		}
		if value == nil {
			return nil, argError(key, "null is not allowed")
		}
		values[key] = value
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil, argError("arguments", "incomplete object")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, argError("arguments", "trailing data")
	}
	return values, nil
}

// encoding/json v1 replaces unmatched UTF-16 surrogates; reject those before
// decoding so exact content cannot silently change. Escaped backslashes skip.
func validSurrogates(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		u, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if u >= 0xdc00 && u <= 0xdfff {
			return false
		}
		if u >= 0xd800 && u <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			v, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || v < 0xdc00 || v > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

// decimalInteger implements mathematical JSON integers without float64 and
// without exponent-sized allocations. Integral decimal/exponent forms are valid.
func decimalInteger(s string) (string, bool) {
	negative := strings.HasPrefix(s, "-")
	if negative {
		s = s[1:]
	}
	exponent := int64(0)
	if at := strings.IndexAny(s, "eE"); at >= 0 {
		e, err := strconv.ParseInt(s[at+1:], 10, 64)
		if err != nil {
			return "", false
		}
		exponent = e
		s = s[:at]
	}
	if at := strings.IndexByte(s, '.'); at >= 0 {
		fraction := int64(len(s) - at - 1)
		if exponent < math.MinInt64+fraction {
			return "", false
		}
		exponent -= fraction
		s = s[:at] + s[at+1:]
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0", true
	}
	if exponent < 0 {
		trimmed := strings.TrimRight(s, "0")
		zeros := int64(len(s) - len(trimmed))
		use := min(zeros, -max(exponent, -int64(len(s))))
		s = s[:len(s)-int(use)]
		exponent += use
	}
	if exponent < 0 || exponent > 20 || len(s) > 20-int(exponent) {
		return "", false
	}
	s += strings.Repeat("0", int(exponent))
	if negative {
		s = "-" + s
	}
	return s, true
}

func validateFields(spec toolSpec, values map[string]any, limits contract.Limits) (map[string]any, error) {
	if _, ok := spec.fields["timeout_seconds"]; ok {
		def, max := limits.RDP.ToolTimeout, limits.RDP.ToolTimeoutMax
		if spec.source == "Shell" {
			def, max = limits.RDP.ShellTimeout, limits.RDP.ShellTimeoutMax
		}
		if spec.name == "ssh_execute" {
			def, max = limits.SSH.CommandTimeout, limits.SSH.CommandTimeoutMax
		}
		if err := timeout(nil, def, max); err != nil {
			return nil, err
		}
	}
	if err := argumentBudget(values, limits.MaxArgumentBytes); err != nil {
		return nil, err
	}
	normalized := make(map[string]any, len(spec.fields))
	unknown := []string{}
	for key := range values {
		if _, ok := spec.fields[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, argError("arguments", fmt.Sprintf("unknown property %q", unknown[0]))
	}
	for _, name := range slices.Sorted(maps.Keys(spec.fields)) {
		f := spec.fields[name]
		v, present := values[name]
		if !present {
			if f.required {
				return nil, argError(name, "required field")
			}
			v = f.def
			if v == nil {
				continue
			}
		}
		value, err := f.validate(v)
		if err != nil {
			return nil, argError(name, err.Error())
		}
		normalized[name] = value
	}
	if err := crossValidate(spec, values, normalized, limits); err != nil {
		return nil, err
	}
	return normalized, nil
}

// Count a minimal equivalent JSON object without copying large direct-call
// strings. strictObject separately bounds the actual raw bytes, including
// optional escaping, number spelling and whitespace supplied by the caller.
func argumentBudget(values map[string]any, maxBytes int64) error {
	// Even an empty direct-call object has the two-byte JSON representation {}.
	if maxBytes < 2 {
		return argError("arguments", "invalid argument byte policy")
	}
	left := maxBytes - 2
	count := 0
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		n := int64(len(name)) + 3
		if count > 0 {
			n++
		}
		count++
		switch x := v.(type) {
		case string:
			if !utf8.ValidString(x) {
				return argError(name, "invalid utf-8")
			}
			n += 2
			for _, r := range x {
				switch {
				case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
					n += 2
				case r < 32:
					n += 6
				default:
					n += int64(utf8.RuneLen(r))
				}
				if n > left {
					return argError("arguments", "argument byte ceiling exceeded")
				}
			}
		case json.Number:
			size := len(x)
			if integer, ok := decimalInteger(string(x)); ok {
				size = min(size, len(integer))
				trimmed := strings.TrimRight(integer, "0")
				if zeros := len(integer) - len(trimmed); zeros > 0 && trimmed != "" {
					size = min(size, len(trimmed)+1+len(strconv.Itoa(zeros)))
				}
			}
			n += int64(size)
		case bool:
			if x {
				n += 4
			} else {
				n += 5
			}
		case []any:
			if len(x) > 1000 {
				return argError(name, "too many items")
			}
			b, err := json.Marshal(x)
			if err != nil {
				return argError(name, "invalid items")
			}
			n += int64(len(b))
		default:
			return argError(name, "unsupported field type")
		}
		if n > left {
			return argError("arguments", "argument byte ceiling exceeded")
		}
		left -= n
	}
	return nil
}
