package contract

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func publicTypes() []any {
	return []any{
		PublicBinding{}, Fault{}, BlockSpec{}, BlockSeal{}, Completion{}, InlineBlock{}, StreamInfo{}, ResultInfo{}, PageAck{}, Page{}, ConnectionInfo{}, JobInfo{}, ResumeReceipt{}, OperationInfo{}, TaskInfo{}, LocalTargetInfo{}, TargetInfo{}, TargetPage{}, ConnectionPage{}, JobPage{}, OperationPage{}, TaskPage{}, CancelReceipt{}, RDPReply{}, UploadInfo{}, ChunkReceipt{},
	}
}

func outputSchema(typ reflect.Type) map[string]any {
	if typ.Kind() == reflect.Pointer {
		return outputSchema(typ.Elem())
	}
	if typ == reflect.TypeFor[time.Time]() {
		return map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "maxLength": 35}
	}
	if typ == reflect.TypeFor[[32]byte]() {
		return map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "minLength": 64, "maxLength": 64}
	}
	if typ.Kind() == reflect.Struct {
		properties := map[string]any{}
		required := []string{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			name, opts, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			properties[name] = outputSchema(field.Type)
			if name == "limit" {
				properties[name] = map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}
			}
			if name == "text" {
				properties[name] = map[string]any{"type": "string", "maxLength": 32768}
			}
			if typ == reflect.TypeFor[Page]() && name == "data" {
				properties[name] = map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": 349528}
			}
			if !strings.Contains(opts, "omitempty") {
				required = append(required, name)
			}
		}
		if typ == reflect.TypeFor[JobInfo]() {
			properties["run_timeout_seconds"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 2147483647}
			required = append(required, "run_timeout_seconds")
		}
		if typ == reflect.TypeFor[Page]() {
			properties["decoded_bytes"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 262144}
			properties["encoding"] = map[string]any{"type": "string", "const": "base64"}
			required = append(required, "decoded_bytes", "encoding")
		}
		schema := map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
		if typ == reflect.TypeFor[RDPReply]() {
			schema["oneOf"] = []any{map[string]any{"required": []string{"inline"}}, map[string]any{"required": []string{"operation"}}}
		}
		return schema
	}
	if typ.Kind() == reflect.Slice {
		if typ.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": 1398104}
		}
		return map[string]any{"type": "array", "items": outputSchema(typ.Elem()), "maxItems": 1000}
	}
	if typ.Kind() == reflect.Bool {
		return map[string]any{"type": "boolean"}
	}
	if typ.Kind() == reflect.Int32 {
		return map[string]any{"type": "integer", "minimum": math.MinInt32, "maximum": math.MaxInt32}
	}
	if typ.Kind() == reflect.Uint32 {
		return map[string]any{"type": "integer", "minimum": 0, "maximum": json.Number("4294967295")}
	}
	if typ.Kind() >= reflect.Int && typ.Kind() <= reflect.Int64 || typ.Kind() >= reflect.Uint && typ.Kind() <= reflect.Uint64 {
		return map[string]any{"type": "integer", "minimum": 0, "maximum": json.Number("9223372036854775807")}
	}
	schema := map[string]any{"type": "string", "maxLength": 4096}
	switch typ.Name() {
	case "ConnectionID", "LocalTargetRef", "JobID", "OperationID", "TaskID", "ResultRef", "UploadID", "TransferID", "Generation", "TargetRef":
		schema["maxLength"] = 32
		schema["pattern"] = "^([0-9a-f]{32})?$"
	case "TargetID", "PrincipalID", "CredentialRef":
		schema["maxLength"] = 128
		schema["pattern"] = "^[A-Za-z0-9_-]{0,128}$"
	case "Cursor":
		schema["maxLength"] = 192
		schema["pattern"] = "^[!-~]{0,192}$"
	case "State":
		schema["enum"] = []string{"", "prepared", "queued", "blocked", "running", "receiving", "ready", "committing", "completed", "failed", "cancelled", "interrupted", "unknown", "expired"}
	case "Integrity":
		schema["enum"] = []string{"", "pending", "verified", "failed", "unavailable"}
	case "Stream":
		schema["enum"] = []string{"", "stdout", "stderr", "result"}
	case "BlockKind":
		schema["enum"] = []string{"", "text", "image", "binary"}
	case "Protocol":
		schema["enum"] = []string{"ssh", "rdp"}
	case "TargetMode":
		schema["enum"] = []string{"remote", "local"}
	case "CommitOutcome":
		schema["enum"] = []string{"", "not_attempted", "committed", "failed", "unknown"}
	case "UploadPurpose":
		schema["enum"] = []string{"", "ssh_command", "rdp_file"}
	}
	return schema
}

func TestOutputSchemasAndTypedFixtures(t *testing.T) {
	schemas := map[string]any{}
	for _, value := range publicTypes() {
		typ := reflect.TypeOf(value)
		schemas[typ.Name()] = outputSchema(typ)
	}
	writeFixture(t, "output-schemas.json", schemas)
	id := "0123456789abcdef0123456789abcdef"
	at := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	values := map[string]any{
		"Page":       Page{Ref: ResultRef(id), Cursor: "cursor-token", PageBytes: 65536, Data: []byte{0xff, 0xfe, 0, 10}, Block: BlockSpec{Kind: "binary", Stream: "result", MIME: "application/octet-stream"}, Integrity: "verified", EOF: true},
		"JobInfo":    JobInfo{ID: JobID(id), ConnectionID: ConnectionID(id), RunTimeout: 30 * time.Second, CreatedAt: at, State: "queued"},
		"Fault":      &Fault{Code: "page_not_ready", Ack: &PageAck{Cursor: "next-token", Advanced: true, ReclaimedBytes: 4}},
		"UploadInfo": UploadInfo{ID: UploadID(id), Purpose: "rdp_file", SizeBytes: 0, ChunkBytes: 65536, State: "ready", Outcome: "not_attempted", ExpiresAt: at},
		"RDPReply":   RDPReply{Inline: []InlineBlock{{Kind: "text", Text: "ready", MIME: "text/plain"}}},
	}
	fixtures := map[string]any{}
	for name, value := range values {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err = json.Unmarshal(data, &object); err != nil {
			t.Fatal(err)
		}
		schema, ok := schemas[name].(map[string]any)
		if !ok {
			t.Fatal("missing output schema")
		}
		if !validOutput(schema, object) {
			t.Fatalf("fixture does not conform: %s %s", name, data)
		}
		fixtures[name] = json.RawMessage(data)
		object["unknown_payload"] = true
		if validOutput(schema, object) {
			t.Fatal("unknown output property accepted")
		}
	}
	writeFixture(t, "output-fixtures.json", fixtures)
}

func writeFixture(t *testing.T, name string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	path := "../../testdata/contracts/" + name
	if os.Getenv("W1_WRITE_FIXTURES") == "1" {
		if err = os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("%s drift", name)
	}
}

func validOutput(schema map[string]any, value any) bool {
	switch schema["type"] {
	case "object":
		m, ok := value.(map[string]any)
		if !ok {
			return false
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			return false
		}
		for key, v := range m {
			child, ok := props[key].(map[string]any)
			if !ok || !validOutput(child, v) {
				return false
			}
		}
		if required, ok := schema["required"].([]string); ok {
			for _, key := range required {
				if _, ok := m[key]; !ok {
					return false
				}
			}
		}
	case "array":
		items, ok := value.([]any)
		if !ok {
			return false
		}
		child, ok := schema["items"].(map[string]any)
		if !ok {
			return false
		}
		for _, item := range items {
			if !validOutput(child, item) {
				return false
			}
		}
	case "string":
		text, ok := value.(string)
		if !ok {
			return false
		}
		if max, ok := schema["maxLength"].(int); ok && len(text) > max {
			return false
		}
		if pattern, ok := schema["pattern"].(string); ok {
			matched, err := regexp.MatchString(pattern, text)
			if err != nil || !matched {
				return false
			}
		}
	case "integer":
		n, ok := value.(float64)
		if !ok || math.Trunc(n) != n {
			return false
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return false
		}
	}
	return true
}
