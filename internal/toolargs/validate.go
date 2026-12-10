package toolargs

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/4q4r/sallyport/internal/contract"
)

func crossValidate(spec toolSpec, raw, n map[string]any, l contract.Limits) error {
	has := func(s string) bool { _, ok := raw[s]; return ok }
	xor := func(a, b string) error {
		if has(a) == has(b) {
			return argError(a, "provide exactly one complete selector")
		}
		return nil
	}
	pair := func(a, b string) error {
		if has(a) != has(b) {
			return argError(a, "provide both coordinates")
		}
		return nil
	}
	if spec.source != "" {
		switch spec.source {
		case "CancelTask":
		case "GetTaskStatus":
			if stringValue(n, "task_id") != "" {
				if !opaque(stringValue(n, "task_id")) {
					return argError("task_id", "expected 32 lowercase hex characters")
				}
				for _, f := range []string{"connection_id", "local_target_ref", "cursor", "limit"} {
					if has(f) {
						return argError(f, "not allowed with a specific task_id")
					}
				}
				return nil
			}
			if err := xor("connection_id", "local_target_ref"); err != nil {
				return err
			}
		default:
			if err := xor("connection_id", "local_target_ref"); err != nil {
				return err
			}
		}
		if err := pair("x", "y"); err != nil {
			return err
		}
		if err := pair("start_x", "start_y"); err != nil {
			return err
		}
		regionFields := []string{"left", "top", "right", "bottom"}
		count := 0
		for _, f := range regionFields {
			if has(f) {
				count++
			}
		}
		if count != 0 && count != 4 {
			return argError("region", "provide all four flat edges")
		}
		if count == 4 {
			left, top, right, bottom := intValue(n, "left"), intValue(n, "top"), intValue(n, "right"), intValue(n, "bottom")
			if left != 0 || top != 0 || right != 0 || bottom != 0 {
				if err := pixels(right-left, bottom-top, l.RDP.MaxImagePixels); err != nil {
					return err
				}
			}
		}
	}
	switch spec.source {
	case "Click":
		if err := xor("x", "element"); err != nil {
			return err
		}
	case "FocusWindow":
		if err := xor("title", "handle"); err != nil {
			return err
		}
	case "KillProcess":
		if err := xor("pid", "name"); err != nil {
			return err
		}
	case "PlaySound":
		if err := xor("path", "url"); err != nil {
			return err
		}
	case "FileUpload":
		if err := xor("data_base64", "local_path"); err != nil {
			return err
		}
		if has("local_path") && has("local_target_ref") {
			return argError("local_path", "requires a remote controller endpoint")
		}
		if has("data_base64") {
			if err := canonicalBase64(stringValue(n, "data_base64"), l.Input.MaxUploadBytes); err != nil {
				return err
			}
		}
	case "FileDownload":
		if has("local_path") && has("local_target_ref") {
			return argError("local_path", "requires a remote controller endpoint")
		}
	case "Move":
		if boolValue(n, "drag") != has("start_x") {
			return argError("start_x", "drag requires both start coordinates and move rejects unused start coordinates")
		}
		if has("start_x") {
			for _, axis := range []string{"x", "y"} {
				delta := intValue(n, axis) - intValue(n, "start_"+axis)
				if delta < math.MinInt32 || delta > math.MaxInt32 {
					return argError(axis, "coordinate delta exceeds portable int32 range")
				}
			}
		}
	case "Scroll":
		if amount := intValue(n, "amount"); amount < math.MinInt32/120 || amount > math.MaxInt32/120 {
			return argError("amount", "wheel delta exceeds portable int32 range")
		}
	case "App":
		switch stringValue(n, "action") {
		case "launch":
			if !has("name") {
				return argError("name", "launch requires name")
			}
			for _, f := range []string{"handle", "width", "height"} {
				if has(f) {
					return argError(f, "not allowed for launch")
				}
			}
		case "switch":
			if err := xor("name", "handle"); err != nil {
				return err
			}
			for _, f := range []string{"args", "width", "height"} {
				if has(f) {
					return argError(f, "not allowed for switch")
				}
			}
		case "resize":
			for _, f := range []string{"handle", "width", "height"} {
				if !has(f) {
					return argError(f, "required for resize")
				}
			}
			for _, f := range []string{"name", "args"} {
				if has(f) {
					return argError(f, "not allowed for resize")
				}
			}
			if err := pixels(intValue(n, "width"), intValue(n, "height"), l.RDP.MaxImagePixels); err != nil {
				return err
			}
		}
	case "Shortcut":
		if !keyCombo(stringValue(n, "keys")) {
			return argError("keys", "expected supported plus-separated key names")
		}
	case "FileSearch":
		if _, err := filepath.Match(stringValue(n, "pattern"), ""); err != nil {
			return argError("pattern", "invalid glob pattern")
		}
	case "RegRead", "RegWrite":
		root, _, _ := strings.Cut(strings.TrimSpace(stringValue(n, "key")), `\`)
		switch strings.ToUpper(root) {
		case "HKCR", "HKEY_CLASSES_ROOT", "HKCU", "HKEY_CURRENT_USER", "HKLM", "HKEY_LOCAL_MACHINE", "HKU", "HKEY_USERS", "HKCC", "HKEY_CURRENT_CONFIG":
		default:
			return argError("key", "unsupported registry root")
		}
		if spec.source == "RegWrite" {
			data := stringValue(n, "data")
			switch stringValue(n, "reg_type") {
			case "REG_DWORD":
				if _, err := strconv.ParseUint(data, 0, 32); err != nil {
					return argError("data", "expected unsigned dword string")
				}
			case "REG_QWORD":
				if _, err := strconv.ParseUint(data, 0, 64); err != nil {
					return argError("data", "expected unsigned qword string")
				}
			case "REG_BINARY":
				if _, err := hex.DecodeString(strings.TrimPrefix(data, "0x")); err != nil {
					return argError("data", "expected hexadecimal bytes")
				}
			}
		}
	}
	if has("url") {
		u, err := url.Parse(stringValue(n, "url"))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
			return argError("url", "expected http(s) url without credentials")
		}
	}
	switch spec.name {
	case "ssh_execute":
		if err := xor("command", "upload_id"); err != nil {
			return err
		}
	case "ssh_connect":
		if has("target_id") {
			for _, f := range []string{"host", "port", "username", "credential_ref"} {
				if has(f) {
					return argError(f, "profile does not accept raw endpoint fields")
				}
			}
		} else {
			for _, f := range []string{"host", "username", "credential_ref"} {
				if !has(f) {
					return argError(f, "required for raw ssh selection")
				}
			}
		}
	case "rdp_upload_begin":
		if err := xor("connection_id", "local_target_ref"); err != nil {
			return err
		}
	case "ssh_upload_chunk", "rdp_upload_chunk":
		if l.Input.ChunkBytes <= 0 {
			return argError("data_base64", "invalid effective chunk policy")
		}
		if stringValue(n, "data_base64") == "" {
			return argError("data_base64", "staged upload chunks must contain data")
		}
		if err := canonicalBase64(stringValue(n, "data_base64"), l.Input.ChunkBytes); err != nil {
			return err
		}
		if intValue(n, "offset")%l.Input.ChunkBytes != 0 {
			return argError("offset", "expected fixed chunk alignment")
		}
	}
	return nil
}

func intValue(m map[string]any, key string) int64 {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0
	}
	v, _ := strconv.ParseInt(n.String(), 10, 64)
	return v
}
func stringValue(m map[string]any, key string) string { s, _ := m[key].(string); return s }
func boolValue(m map[string]any, key string) bool     { b, _ := m[key].(bool); return b }
func pixels(width, height, maxPixels int64) error {
	if width <= 0 || height <= 0 || width > math.MaxInt32 || height > math.MaxInt32 || maxPixels <= 0 || width > maxPixels/height || width > int64(int(^uint(0)>>1))/4/height {
		return argError("region", "dimensions exceed checked pixel/allocation policy")
	}
	return nil
}
func canonicalBase64(s string, maxBytes int64) error {
	if maxBytes < 0 || strings.ContainsAny(s, "\r\n") || len(s)%4 != 0 {
		return argError("data_base64", "expected canonical padded base64")
	}
	decoded := int64(len(s)/4) * 3
	if strings.HasSuffix(s, "==") {
		decoded -= 2
	} else if strings.HasSuffix(s, "=") {
		decoded--
	}
	if decoded > maxBytes {
		return argError("data_base64", "decoded bytes exceed input policy")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(data) != s {
		return argError("data_base64", "expected canonical padded base64")
	}
	return nil
}
func keyCombo(s string) bool {
	count := 0
	for _, part := range strings.Split(strings.ToLower(s), "+") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		count++
		if len(part) == 1 && strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-=[]\\;'`,./", rune(part[0])) {
			continue
		}
		switch part {
		case "ctrl", "control", "alt", "shift", "win", "super", "cmd", "meta", "tab", "enter", "return", "esc", "escape", "space", "backspace", "delete", "del", "insert", "ins", "home", "end", "pageup", "pagedown", "up", "down", "left", "right", "capslock", "printscreen", "numlock", "volumemute", "volumedown", "volumeup":
			continue
		}
		if strings.HasPrefix(part, "f") {
			n, err := strconv.Atoi(part[1:])
			if err == nil && n >= 1 && n <= 24 && strconv.Itoa(n) == part[1:] {
				continue
			}
		}
		return false
	}
	return count > 0
}
