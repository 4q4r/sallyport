package contract

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

func (s SecretMaterial) String() string { return "[redacted secret material]" }
func (s SecretMaterial) MarshalJSON() ([]byte, error) {
	return nil, errors.New("contract: secret material cannot be serialized")
}
func (s SecretMaterial) Format(state fmt.State, _ rune) {
	if _, err := io.WriteString(state, s.String()); err != nil {
		return
	}
}
func (b Binding) MarshalJSON() ([]byte, error) {
	return nil, errors.New("contract: private binding cannot be serialized; use public projection")
}
func (b Binding) String() string { return "[redacted private binding]" }
func (b Binding) Format(state fmt.State, _ rune) {
	if _, err := io.WriteString(state, b.String()); err != nil {
		return
	}
}

// publicBinding returns the allowlisted response projection, never the policy snapshot
// or principal. All values are scalar, so the projection cannot alias policy data.
func publicBinding(b Binding) PublicBinding {
	return PublicBinding{TargetID: b.TargetID, TargetRef: b.TargetRef, ConnectionID: b.ConnectionID, LocalTargetRef: b.LocalTargetRef, ServerGeneration: b.Owner.ServerGeneration, AgentGeneration: b.AgentGeneration}
}

var faultMessages = map[ErrorCode]string{
	"invalid_argument": "invalid argument", "not_found": "reference not found", "unknown_target": "unknown target",
	"credential_not_authorized": "credential not authorized", "response_budget": "response budget exceeded",
	"request_too_large": "request too large", "queue_full": "queue capacity reached", "staging_full": "staging capacity reached",
	"page_not_ready": "page not ready", "page_size_conflict": "page byte budget already fixed", "cursor_reclaimed": "cursor reclaimed",
	"result_expired": "result expired", "deadline_exceeded": "deadline exceeded", "cancelled": "cancelled",
	"connection_lost": "connection lost", "outcome_unknown": "outcome unknown", "trust_required": "operator trust approval required",
	"host_key_changed": "host key changed", "integrity_failed": "integrity check failed", "generation_changed": "generation changed",
	"cleanup_failed": "cleanup failed",
}

func (e *Fault) safe() Fault {
	if e == nil {
		return Fault{Code: "invalid_argument", Message: "invalid argument"}
	}
	message, ok := faultMessages[e.Code]
	if !ok {
		return Fault{Code: "invalid_argument", Message: "invalid argument"}
	}
	s := Fault{Code: e.Code, Message: message}
	if safeField(e.Field) {
		s.Field = e.Field
	}
	if hexHandle(e.Reference) {
		s.Reference = e.Reference
	}
	switch e.Code {
	case "invalid_argument":
		s.Recovery = "check the field and allowed range"
	case "trust_required", "host_key_changed":
		s.Recovery = "ask the local operator to inspect trust"
	case "outcome_unknown":
		s.Recovery = "inspect existing state before any new operation"
	case "page_not_ready":
		s.Recovery = "retry the same cursor and page budget"
	}
	if e.Ack != nil && len(e.Ack.Cursor) <= 192 && safeASCII(string(e.Ack.Cursor)) && e.Ack.ReclaimedBytes >= 0 {
		ack := *e.Ack
		s.Ack = &ack
	}
	return s
}
func safeField(s string) bool {
	if s == "" {
		return true
	}
	for _, field := range strings.Fields("arguments name target_id credential_ref connection_id local_target_ref command upload_id timeout_seconds use_login_shell enable_pty pty_cols pty_rows x y start_x start_y left top right bottom region element button action text clear press_enter amount horizontal drag duration keys seconds title handle args width height cwd filter sort_by limit pid force message path url encoding content append show_hidden pattern recursive local_path data_base64 key value_name data reg_type schedule host count port connect_timeout_seconds log_name level fps max_width max_elements quality use_vision monitor task_id cursor job_id job_ids operation_id result_ref stream page_bytes offset size_bytes sha256") {
		if s == field {
			return true
		}
	}
	return false
}
func safeASCII(s string) bool {
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
func hexHandle(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
func (e *Fault) Error() string { s := e.safe(); return string(s.Code) + ": " + s.Message }
func (e Fault) MarshalJSON() ([]byte, error) {
	type wire Fault
	s := e.safe()
	return json.Marshal(wire(s))
}
func (e Fault) Format(state fmt.State, _ rune) {
	if _, err := io.WriteString(state, e.Error()); err != nil {
		return
	}
}

// publicValue is deliberately limited to leaf DTO data. It applies the same
// units/UTC/bytes rules at every nesting depth, including list responses.
func publicValue(v reflect.Value) (any, error) {
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil, nil
		}
		return publicValue(v.Elem())
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, nil
		}
		if fault, ok := v.Interface().(*Fault); ok {
			safe := fault.safe()
			type wire Fault
			return wire(safe), nil
		}
		return publicValue(v.Elem())
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		at, ok := v.Interface().(time.Time)
		if !ok {
			return nil, errors.New("contract: invalid timestamp")
		}
		return at.UTC(), nil
	}
	if v.Type() == reflect.TypeFor[time.Duration]() {
		return nil, errors.New("contract: duration needs explicit units")
	}
	if v.Type() == reflect.TypeFor[Binding]() || v.Type() == reflect.TypeFor[SecretMaterial]() {
		return nil, errors.New("contract: private data cannot be serialized")
	}
	switch v.Kind() {
	case reflect.Struct:
		m := map[string]any{}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			tag := f.Tag.Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if name == "-" {
				continue
			}
			if name == "" {
				return nil, errors.New("contract: public field missing json tag")
			}
			child := v.Field(i)
			if strings.Contains(opts, "omitempty") && (child.IsZero() || (child.Kind() == reflect.Slice && child.Len() == 0)) {
				continue
			}
			x, err := publicValue(child)
			if err != nil {
				return nil, err
			}
			m[name] = x
		}
		if v.Type() == reflect.TypeFor[JobInfo]() {
			d := time.Duration(v.FieldByName("RunTimeout").Int())
			if d < 0 || d%time.Second != 0 {
				return nil, errors.New("contract: run timeout needs whole seconds")
			}
			m["run_timeout_seconds"] = int64(d / time.Second)
		}
		if v.Type() == reflect.TypeFor[Page]() {
			m["decoded_bytes"] = int64(v.FieldByName("Data").Len())
			m["encoding"] = "base64"
		}
		if v.Type() == reflect.TypeFor[RDPReply]() && !v.FieldByName("Inline").IsNil() {
			inline, err := publicValue(v.FieldByName("Inline"))
			if err != nil {
				return nil, err
			}
			m["inline"] = inline
		}
		return m, nil
	case reflect.Array:
		if v.Type() == reflect.TypeFor[[32]byte]() {
			digest, ok := v.Interface().([32]byte)
			if !ok {
				return nil, errors.New("contract: invalid digest")
			}
			return hex.EncodeToString(digest[:]), nil
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return base64.StdEncoding.EncodeToString(v.Bytes()), nil
		}
		x := make([]any, v.Len())
		for i := 0; i < v.Len(); i++ {
			item, err := publicValue(v.Index(i))
			if err != nil {
				return nil, err
			}
			x[i] = item
		}
		return x, nil
	}
	return v.Interface(), nil
}
func marshalPublic(v any) ([]byte, error) {
	value, err := publicValue(reflect.ValueOf(v))
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func (b BlockSeal) MarshalJSON() ([]byte, error)       { return marshalPublic(b) }
func (b Completion) MarshalJSON() ([]byte, error)      { return marshalPublic(b) }
func (b InlineBlock) MarshalJSON() ([]byte, error)     { return marshalPublic(b) }
func (b ResultInfo) MarshalJSON() ([]byte, error)      { return marshalPublic(b) }
func (b Page) MarshalJSON() ([]byte, error)            { return marshalPublic(b) }
func (b ConnectionInfo) MarshalJSON() ([]byte, error)  { return marshalPublic(b) }
func (b JobInfo) MarshalJSON() ([]byte, error)         { return marshalPublic(b) }
func (b OperationInfo) MarshalJSON() ([]byte, error)   { return marshalPublic(b) }
func (b TaskInfo) MarshalJSON() ([]byte, error)        { return marshalPublic(b) }
func (b LocalTargetInfo) MarshalJSON() ([]byte, error) { return marshalPublic(b) }
func (b TargetInfo) MarshalJSON() ([]byte, error)      { return marshalPublic(b) }
func (b TargetPage) MarshalJSON() ([]byte, error)      { return marshalPublic(b) }
func (b ConnectionPage) MarshalJSON() ([]byte, error)  { return marshalPublic(b) }
func (b JobPage) MarshalJSON() ([]byte, error)         { return marshalPublic(b) }
func (b OperationPage) MarshalJSON() ([]byte, error)   { return marshalPublic(b) }
func (b TaskPage) MarshalJSON() ([]byte, error)        { return marshalPublic(b) }
func (b CancelReceipt) MarshalJSON() ([]byte, error)   { return marshalPublic(b) }
func (b UploadInfo) MarshalJSON() ([]byte, error)      { return marshalPublic(b) }
func (b ChunkReceipt) MarshalJSON() ([]byte, error)    { return marshalPublic(b) }
func (b ResumeReceipt) MarshalJSON() ([]byte, error)   { return marshalPublic(b) }
func (b RDPReply) MarshalJSON() ([]byte, error) {
	if (b.Inline == nil) == (b.Operation == nil) {
		return nil, errors.New("contract: rdp reply requires exactly one inline or operation result")
	}
	return marshalPublic(b)
}
