package contract

import (
	"bytes"
	"encoding/json"
	"flag"
	"math"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

const opaqueIDPattern = "^[0-9a-f]{32}$"

var updateFixtures = flag.Bool("update-fixtures", false, "rewrite testdata/contracts fixtures")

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
			properties[name] = outputSchemaForField(typ, name, field.Type)
			if name == "limit" {
				properties[name] = map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}
			}
			if name == "text" {
				properties[name] = map[string]any{"type": "string", "maxLength": 32768}
			}
			if typ == reflect.TypeFor[Page]() && name == "data" {
				properties[name] = map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": 1398104}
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
			properties["decoded_bytes"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 1048576}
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
		schema["pattern"] = opaqueIDPattern
	case "TargetID", "PrincipalID", "CredentialRef":
		schema["maxLength"] = 128
		schema["pattern"] = "^[A-Za-z0-9_-]{1,128}$"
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

func outputSchemaForField(parent reflect.Type, name string, typ reflect.Type) map[string]any {
	schema := outputSchema(typ)
	switch parent {
	case reflect.TypeFor[PublicBinding]():
		// Endpoint and selection modes can leave these binding members empty.
		// ServerGeneration always identifies the owner, including for local targets.
		switch name {
		case "target_id":
			schema["pattern"] = "^[A-Za-z0-9_-]{0,128}$"
		case "target_ref", "connection_id", "local_target_ref", "agent_generation":
			schema["pattern"] = "^([0-9a-f]{32})?$"
		}
	case reflect.TypeFor[CancelReceipt]():
		if name == "reference" {
			// A cancel receipt echoes a job, operation, or task ID.
			schema["pattern"] = opaqueIDPattern
			schema["maxLength"] = 32
		}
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
	// Synthetic fixture IDs do not imply an issued task for controller-local work.
	id := "0123456789abcdef0123456789abcdef"
	binding := PublicBinding{ServerGeneration: Generation(id)}
	at := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	controllerLocal := OperationInfo{
		ID: OperationID(id), Binding: binding, State: "running",
		Result:    ResultInfo{Ref: ResultRef(id), Binding: binding, State: "receiving"},
		CreatedAt: at, AbsoluteDeadline: at.Add(time.Minute),
	}
	agentBacked := controllerLocal
	agentBacked.TaskID = TaskID(id)
	inlineTask := TaskInfo{ID: TaskID(id), Binding: binding, OperationID: OperationID(id), Tool: "GetClipboard", State: "completed", Integrity: "verified", CreatedAt: at}
	streamedTask := inlineTask
	streamedTask.ResultRef = ResultRef(id)
	values := map[string]any{
		"Page":                       Page{Ref: ResultRef(id), Cursor: "cursor-token", PageBytes: 65536, Data: []byte{0xff, 0xfe, 0, 10}, Block: BlockSpec{Kind: "binary", Stream: "result", MIME: "application/octet-stream"}, Integrity: "verified", EOF: true},
		"JobInfo":                    JobInfo{ID: JobID(id), ConnectionID: ConnectionID(id), RunTimeout: 30 * time.Second, CreatedAt: at, State: "queued", Binding: binding, Output: ResultInfo{Ref: ResultRef(id), Binding: binding}},
		"Fault":                      &Fault{Code: "page_not_ready", Ack: &PageAck{Cursor: "next-token", Advanced: true, ReclaimedBytes: 4}},
		"UploadInfo":                 UploadInfo{ID: UploadID(id), Purpose: "rdp_file", SizeBytes: 0, ChunkBytes: 65536, State: "ready", Outcome: "not_attempted", ExpiresAt: at, Binding: binding},
		"RDPReply":                   RDPReply{Inline: []InlineBlock{{Kind: "text", Text: "ready", MIME: "text/plain"}}},
		"OperationInfo":              controllerLocal,
		"OperationInfo.agent_backed": agentBacked,
		"OperationPage":              OperationPage{Items: []OperationInfo{controllerLocal, agentBacked}, Limit: 50},
		"RDPReply.controller_local":  RDPReply{Operation: &controllerLocal},
		"RDPReply.agent_backed":      RDPReply{Operation: &agentBacked},
		"TaskInfo.inline":            inlineTask,
		"TaskInfo.streamed":          streamedTask,
		"TaskPage":                   TaskPage{Items: []TaskInfo{inlineTask, streamedTask}, Limit: 50},
		"RDPReply.inline_task":       RDPReply{Inline: []InlineBlock{{Kind: "text", Text: "clipboard text", MIME: "text/plain"}}, Task: &inlineTask},
		"RDPReply.streamed_task":     RDPReply{Operation: &agentBacked, Task: &streamedTask},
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
		schemaName, _, _ := strings.Cut(name, ".")
		schema, ok := schemas[schemaName].(map[string]any)
		if !ok {
			t.Fatal("missing output schema")
		}
		if !validOutput(schema, object) {
			t.Fatalf("fixture does not conform: %s %s", name, data)
		}
		if err := publishedOutputSchema(t, schemaName).Validate(object); err != nil {
			t.Fatalf("fixture %s rejected by published schema: %v", name, err)
		}
		fixtures[name] = json.RawMessage(data)
		object["unknown_payload"] = true
		if validOutput(schema, object) {
			t.Fatal("unknown output property accepted")
		}
	}
	writeFixture(t, "output-fixtures.json", fixtures)
}

func TestOperationTaskAssociationPublishedSchema(t *testing.T) {
	// All IDs below are synthetic contract-test handles, never issued product IDs.
	const id = "0123456789abcdef0123456789abcdef"
	const taskID = "abcdef0123456789abcdef0123456789"
	binding := PublicBinding{ServerGeneration: Generation(id)}
	at := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"OperationInfo", "OperationPage", "RDPReply"} {
		t.Run(name, func(t *testing.T) {
			schema := publishedOutputSchema(t, name)
			for _, mode := range []struct {
				name string
				task TaskID
			}{
				{name: "controller_local"},
				{name: "agent_backed", task: taskID},
			} {
				t.Run(mode.name, func(t *testing.T) {
					operation := OperationInfo{
						ID: OperationID(id), Binding: binding, State: "running", TaskID: mode.task,
						Result:    ResultInfo{Ref: ResultRef(id), Binding: binding, State: "receiving"},
						CreatedAt: at, AbsoluteDeadline: at.Add(time.Minute),
					}
					var value any = operation
					switch name {
					case "OperationPage":
						value = OperationPage{Items: []OperationInfo{operation}, Limit: 50}
					case "RDPReply":
						value = RDPReply{Operation: &operation}
					}
					wire := outputObject(t, value)
					item := wire
					switch name {
					case "OperationPage":
						item = wire["items"].([]any)[0].(map[string]any)
					case "RDPReply":
						item = wire["operation"].(map[string]any)
					}
					if got, present := item["task_id"]; mode.task == "" {
						if present {
							t.Errorf("controller-local operation emitted task_id=%#v", got)
						}
					} else if !present || got != taskID {
						t.Errorf("agent task association=%#v present=%v, want %q", got, present, taskID)
					}
					if err := schema.Validate(wire); err != nil {
						t.Errorf("valid operation rejected by published schema: %v", err)
					}
					delete(item, "task_id")
					if err := schema.Validate(wire); err != nil {
						t.Errorf("absent task association rejected by published schema: %v", err)
					}
					for _, bad := range []any{"", nil, id[:31], id + "0", strings.ToUpper(id), id[:31] + "g"} {
						item["task_id"] = bad
						if err := schema.Validate(wire); err == nil {
							t.Errorf("published schema accepted present invalid task_id=%#v", bad)
						}
					}
				})
			}
		})
	}
}

func TestTaskResultAssociationPublishedSchema(t *testing.T) {
	// Synthetic handles describe inline and streamed modes without issuing results.
	const id = "0123456789abcdef0123456789abcdef"
	const resultRef = "abcdef0123456789abcdef0123456789"
	binding := PublicBinding{TargetID: "desktop", LocalTargetRef: LocalTargetRef(id), ServerGeneration: Generation(id), AgentGeneration: Generation(id)}
	at := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	inline := TaskInfo{ID: TaskID(id), Binding: binding, OperationID: OperationID(id), Tool: "GetClipboard", State: "completed", Integrity: "verified", CreatedAt: at}
	streamed := inline
	streamed.ResultRef = ResultRef(resultRef)
	operation := OperationInfo{ID: OperationID(id), TaskID: TaskID(id), Binding: binding, Result: ResultInfo{Ref: ResultRef(resultRef), Binding: binding}, CreatedAt: at, AbsoluteDeadline: at}
	for _, tc := range []struct {
		name   string
		schema string
		value  any
		refs   []string
	}{
		{name: "task_inline", schema: "TaskInfo", value: inline, refs: []string{""}},
		{name: "task_streamed", schema: "TaskInfo", value: streamed, refs: []string{resultRef}},
		{name: "page_inline", schema: "TaskPage", value: TaskPage{Items: []TaskInfo{inline}, Limit: 50}, refs: []string{""}},
		{name: "page_streamed", schema: "TaskPage", value: TaskPage{Items: []TaskInfo{streamed}, Limit: 50}, refs: []string{resultRef}},
		{name: "page_mixed", schema: "TaskPage", value: TaskPage{Items: []TaskInfo{inline, streamed}, Limit: 50}, refs: []string{"", resultRef}},
		{name: "reply_inline", schema: "RDPReply", value: RDPReply{Inline: []InlineBlock{{Kind: "text", Text: "clipboard text", MIME: "text/plain"}}, Task: &inline}, refs: []string{""}},
		{name: "reply_managed", schema: "RDPReply", value: RDPReply{Operation: &operation, Task: &streamed}, refs: []string{resultRef}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema := publishedOutputSchema(t, tc.schema)
			wire := outputObject(t, tc.value)
			if err := schema.Validate(wire); err != nil {
				t.Errorf("valid task mode rejected by published schema: %v", err)
			}
			items := []any{wire}
			switch tc.schema {
			case "TaskPage":
				items = wire["items"].([]any)
			case "RDPReply":
				items = []any{wire["task"]}
			}
			for i, value := range items {
				item := value.(map[string]any)
				got, present := item["result_ref"]
				if tc.refs[i] == "" {
					if present {
						t.Errorf("inline task emitted result_ref=%#v", got)
					}
				} else if !present || got != tc.refs[i] {
					t.Errorf("streamed result_ref=%#v present=%v, want %q", got, present, tc.refs[i])
				}
				delete(item, "result_ref")
				if err := schema.Validate(wire); err != nil {
					t.Errorf("absent result association rejected: %v", err)
				}
				item["result_ref"] = resultRef
			}
			if err := schema.Validate(wire); err != nil {
				t.Fatalf("valid result reference control rejected: %v", err)
			}
			for _, value := range items {
				item := value.(map[string]any)
				for _, bad := range []any{"", nil, id[:31], id + "0", strings.ToUpper(id), id[:31] + "g", 1, false, []any{}, map[string]any{}} {
					item["result_ref"] = bad
					if err := schema.Validate(wire); err == nil {
						t.Errorf("published schema accepted present invalid result_ref=%#v", bad)
					}
				}
				item["result_ref"] = resultRef
			}
		})
	}
}

func TestIssuedHandlesRemainRequiredPublishedSchema(t *testing.T) {
	// Synthetic handles isolate schema requirements from any issuing backend.
	const id = "0123456789abcdef0123456789abcdef"
	binding := PublicBinding{ServerGeneration: Generation(id)}
	at := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	operation := OperationInfo{
		ID: OperationID(id), TaskID: TaskID(id), Binding: binding,
		Result: ResultInfo{Ref: ResultRef(id), Binding: binding}, CreatedAt: at, AbsoluteDeadline: at,
	}
	task := TaskInfo{ID: TaskID(id), OperationID: OperationID(id), ResultRef: ResultRef(id), Binding: binding, CreatedAt: at}
	for _, tc := range []struct {
		name   string
		value  any
		fields [][]string
	}{
		{name: "ResultInfo", value: operation.Result, fields: [][]string{{"ref"}, {"binding", "server_generation"}}},
		{name: "Page", value: Page{Ref: ResultRef(id)}, fields: [][]string{{"ref"}}},
		{name: "OperationInfo", value: operation, fields: [][]string{
			{"id"}, {"binding", "server_generation"}, {"result", "ref"}, {"result", "binding", "server_generation"},
		}},
		{name: "TaskInfo", value: task, fields: [][]string{
			{"id"}, {"operation_id"}, {"binding", "server_generation"},
		}},
		{name: "TaskPage", value: TaskPage{Items: []TaskInfo{task}, Limit: 50}, fields: [][]string{{"id"}, {"operation_id"}, {"binding", "server_generation"}}},
		{name: "RDPReply", value: RDPReply{Operation: &operation, Task: &task}, fields: [][]string{{"id"}, {"operation_id"}, {"binding", "server_generation"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema := publishedOutputSchema(t, tc.name)
			wire := outputObject(t, tc.value)
			if err := schema.Validate(wire); err != nil {
				t.Fatalf("valid issued handles rejected: %v", err)
			}
			for _, path := range tc.fields {
				t.Run(strings.Join(path, "."), func(t *testing.T) {
					item := wire
					switch tc.name {
					case "TaskPage":
						item = wire["items"].([]any)[0].(map[string]any)
					case "RDPReply":
						item = wire["task"].(map[string]any)
					}
					for _, part := range path[:len(path)-1] {
						item = item[part].(map[string]any)
					}
					field := path[len(path)-1]
					delete(item, field)
					if err := schema.Validate(wire); err == nil {
						t.Error("published schema accepted missing issued handle")
					}
					for _, bad := range []any{"", nil, id[:31], id + "0", strings.ToUpper(id), id[:31] + "g"} {
						item[field] = bad
						if err := schema.Validate(wire); err == nil {
							t.Errorf("published schema accepted invalid issued handle=%#v", bad)
						}
					}
					item[field] = id
				})
			}
		})
	}
}

func publishedOutputSchema(t *testing.T, name string) *jsonschema.Resolved {
	t.Helper()
	data, err := os.ReadFile("../../testdata/contracts/output-schemas.json")
	if err != nil {
		t.Fatal(err)
	}
	schemas := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &schemas); err != nil {
		t.Fatal(err)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemas[name], &schema); err != nil {
		t.Fatal(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func outputObject(t *testing.T, value any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	object := map[string]any{}
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func TestOutputHandleBoundaries(t *testing.T) {
	tests := []outputHandleBoundary{
		opaqueHandle("PublicBinding.target_ref", reflect.TypeFor[PublicBinding](), true, "target_ref"),
		opaqueHandle("PublicBinding.connection_id", reflect.TypeFor[PublicBinding](), true, "connection_id"),
		opaqueHandle("PublicBinding.local_target_ref", reflect.TypeFor[PublicBinding](), true, "local_target_ref"),
		registeredHandle("PublicBinding.target_id", reflect.TypeFor[PublicBinding](), true, "target_id"),
		opaqueHandle("PublicBinding.server_generation", reflect.TypeFor[PublicBinding](), false, "server_generation"),
		opaqueHandle("PublicBinding.agent_generation", reflect.TypeFor[PublicBinding](), true, "agent_generation"),
		opaqueHandle("ResultInfo.ref", reflect.TypeFor[ResultInfo](), false, "ref"),
		opaqueHandle("Page.ref", reflect.TypeFor[Page](), false, "ref"),
		opaqueHandle("ConnectionInfo.id", reflect.TypeFor[ConnectionInfo](), false, "id"),
		opaqueHandle("ConnectionInfo.binding.server_generation", reflect.TypeFor[ConnectionInfo](), false, "binding", "server_generation"),
		opaqueHandle("JobInfo.id", reflect.TypeFor[JobInfo](), false, "id"),
		opaqueHandle("JobInfo.connection_id", reflect.TypeFor[JobInfo](), false, "connection_id"),
		opaqueHandle("ResultInfo.binding.server_generation", reflect.TypeFor[ResultInfo](), false, "binding", "server_generation"),
		opaqueHandle("JobInfo.output.binding.server_generation", reflect.TypeFor[JobInfo](), false, "output", "binding", "server_generation"),
		opaqueHandle("JobInfo.output.ref", reflect.TypeFor[JobInfo](), false, "output", "ref"),
		opaqueHandle("JobInfo.binding.server_generation", reflect.TypeFor[JobInfo](), false, "binding", "server_generation"),
		opaqueHandle("ResumeReceipt.connection_id", reflect.TypeFor[ResumeReceipt](), false, "connection_id"),
		opaqueHandle("ResumeReceipt.job_ids[]", reflect.TypeFor[ResumeReceipt](), false, "job_ids", "[]"),
		opaqueHandle("OperationInfo.id", reflect.TypeFor[OperationInfo](), false, "id"),
		opaqueHandle("OperationInfo.task_id", reflect.TypeFor[OperationInfo](), false, "task_id?"),
		opaqueHandle("OperationInfo.result.binding.server_generation", reflect.TypeFor[OperationInfo](), false, "result", "binding", "server_generation"),
		opaqueHandle("OperationInfo.result.ref", reflect.TypeFor[OperationInfo](), false, "result", "ref"),
		opaqueHandle("OperationInfo.binding.server_generation", reflect.TypeFor[OperationInfo](), false, "binding", "server_generation"),
		opaqueHandle("TaskInfo.id", reflect.TypeFor[TaskInfo](), false, "id"),
		opaqueHandle("TaskInfo.operation_id", reflect.TypeFor[TaskInfo](), false, "operation_id"),
		opaqueHandle("TaskInfo.result_ref", reflect.TypeFor[TaskInfo](), false, "result_ref?"),
		opaqueHandle("TaskInfo.binding.server_generation", reflect.TypeFor[TaskInfo](), false, "binding", "server_generation"),
		opaqueHandle("LocalTargetInfo.ref", reflect.TypeFor[LocalTargetInfo](), false, "ref"),
		opaqueHandle("LocalTargetInfo.binding.server_generation", reflect.TypeFor[LocalTargetInfo](), false, "binding", "server_generation"),
		registeredHandle("TargetInfo.id", reflect.TypeFor[TargetInfo](), false, "id"),
		registeredHandle("TargetPage.items[].id", reflect.TypeFor[TargetPage](), false, "items", "[]", "id"),
		registeredHandle("ConnectionPage.items[].binding.target_id", reflect.TypeFor[ConnectionPage](), true, "items", "[]", "binding", "target_id"),
		registeredHandle("JobPage.items[].binding.target_id", reflect.TypeFor[JobPage](), true, "items", "[]", "binding", "target_id"),
		registeredHandle("OperationPage.items[].binding.target_id", reflect.TypeFor[OperationPage](), true, "items", "[]", "binding", "target_id"),
		registeredHandle("TaskPage.items[].binding.target_id", reflect.TypeFor[TaskPage](), true, "items", "[]", "binding", "target_id"),
		registeredHandle("JobInfo.binding.target_id", reflect.TypeFor[JobInfo](), true, "binding", "target_id"),
		registeredHandle("OperationInfo.binding.target_id", reflect.TypeFor[OperationInfo](), true, "binding", "target_id"),
		registeredHandle("TaskInfo.binding.target_id", reflect.TypeFor[TaskInfo](), true, "binding", "target_id"),
		registeredHandle("LocalTargetInfo.binding.target_id", reflect.TypeFor[LocalTargetInfo](), true, "binding", "target_id"),
		registeredHandle("UploadInfo.binding.target_id", reflect.TypeFor[UploadInfo](), true, "binding", "target_id"),
		registeredHandle("ChunkReceipt.upload.binding.target_id", reflect.TypeFor[ChunkReceipt](), true, "upload", "binding", "target_id"),
		registeredHandle("ResultInfo.binding.target_id", reflect.TypeFor[ResultInfo](), true, "binding", "target_id"),
		registeredHandle("ConnectionInfo.binding.target_id", reflect.TypeFor[ConnectionInfo](), true, "binding", "target_id"),
		opaqueHandle("CancelReceipt.reference", reflect.TypeFor[CancelReceipt](), false, "reference"),
		opaqueHandle("UploadInfo.id", reflect.TypeFor[UploadInfo](), false, "id"),
		opaqueHandle("UploadInfo.binding.server_generation", reflect.TypeFor[UploadInfo](), false, "binding", "server_generation"),
		opaqueHandle("ChunkReceipt.upload.id", reflect.TypeFor[ChunkReceipt](), false, "upload", "id"),
		opaqueHandle("ChunkReceipt.upload.binding.server_generation", reflect.TypeFor[ChunkReceipt](), false, "upload", "binding", "server_generation"),
		opaqueHandle("JobPage.items[].id", reflect.TypeFor[JobPage](), false, "items", "[]", "id"),
		opaqueHandle("JobPage.items[].connection_id", reflect.TypeFor[JobPage](), false, "items", "[]", "connection_id"),
		opaqueHandle("JobPage.items[].output.ref", reflect.TypeFor[JobPage](), false, "items", "[]", "output", "ref"),
		opaqueHandle("JobPage.items[].output.binding.server_generation", reflect.TypeFor[JobPage](), false, "items", "[]", "output", "binding", "server_generation"),
		opaqueHandle("OperationPage.items[].id", reflect.TypeFor[OperationPage](), false, "items", "[]", "id"),
		opaqueHandle("OperationPage.items[].task_id", reflect.TypeFor[OperationPage](), false, "items", "[]", "task_id?"),
		opaqueHandle("OperationPage.items[].result.ref", reflect.TypeFor[OperationPage](), false, "items", "[]", "result", "ref"),
		opaqueHandle("OperationPage.items[].result.binding.server_generation", reflect.TypeFor[OperationPage](), false, "items", "[]", "result", "binding", "server_generation"),
		opaqueHandle("TaskPage.items[].id", reflect.TypeFor[TaskPage](), false, "items", "[]", "id"),
		opaqueHandle("TaskPage.items[].operation_id", reflect.TypeFor[TaskPage](), false, "items", "[]", "operation_id"),
		opaqueHandle("TaskPage.items[].result_ref", reflect.TypeFor[TaskPage](), false, "items", "[]", "result_ref?"),
		opaqueHandle("ConnectionPage.items[].id", reflect.TypeFor[ConnectionPage](), false, "items", "[]", "id"),
		opaqueHandle("ConnectionPage.items[].binding.server_generation", reflect.TypeFor[ConnectionPage](), false, "items", "[]", "binding", "server_generation"),
		opaqueHandle("JobPage.items[].binding.server_generation", reflect.TypeFor[JobPage](), false, "items", "[]", "binding", "server_generation"),
		opaqueHandle("OperationPage.items[].binding.server_generation", reflect.TypeFor[OperationPage](), false, "items", "[]", "binding", "server_generation"),
		opaqueHandle("TaskPage.items[].binding.server_generation", reflect.TypeFor[TaskPage](), false, "items", "[]", "binding", "server_generation"),
		opaqueHandle("RDPReply.task.id", reflect.TypeFor[RDPReply](), false, "task?", "id"),
		opaqueHandle("RDPReply.task.operation_id", reflect.TypeFor[RDPReply](), false, "task?", "operation_id"),
		opaqueHandle("RDPReply.task.result_ref", reflect.TypeFor[RDPReply](), false, "task?", "result_ref?"),
		opaqueHandle("RDPReply.task.binding.server_generation", reflect.TypeFor[RDPReply](), false, "task?", "binding", "server_generation"),
		opaqueHandle("RDPReply.operation.id", reflect.TypeFor[RDPReply](), false, "operation?", "id"),
		opaqueHandle("RDPReply.operation.task_id", reflect.TypeFor[RDPReply](), false, "operation?", "task_id?"),
		opaqueHandle("RDPReply.operation.binding.server_generation", reflect.TypeFor[RDPReply](), false, "operation?", "binding", "server_generation"),
		opaqueHandle("RDPReply.operation.result.ref", reflect.TypeFor[RDPReply](), false, "operation?", "result", "ref"),
		opaqueHandle("RDPReply.operation.result.binding.server_generation", reflect.TypeFor[RDPReply](), false, "operation?", "result", "binding", "server_generation"),
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema := outputSchemaAtPath(t, outputSchema(tt.root), tt.path)
			for _, value := range tt.valid {
				if !validOutput(schema, value) {
					t.Errorf("valid value %q rejected by generated schema", value)
				}
			}
			for _, value := range tt.malformed {
				if validOutput(schema, value) {
					t.Errorf("malformed value %q accepted by generated schema", value)
				}
			}
			if validOutput(schema, "") != tt.allowEmpty {
				t.Fatalf("empty acceptance = %t, want %t", validOutput(schema, ""), tt.allowEmpty)
			}
		})
	}
}

type outputHandleBoundary struct {
	name       string
	root       reflect.Type
	path       []string
	valid      []string
	malformed  []string
	allowEmpty bool
}

func opaqueHandle(name string, root reflect.Type, allowEmpty bool, path ...string) outputHandleBoundary {
	id := "0123456789abcdef0123456789abcdef"
	return outputHandleBoundary{
		name:       name,
		root:       root,
		path:       path,
		valid:      []string{id},
		malformed:  []string{id[:31], id + "0", strings.ToUpper(id), id[:31] + "g"},
		allowEmpty: allowEmpty,
	}
}

func registeredHandle(name string, root reflect.Type, allowEmpty bool, path ...string) outputHandleBoundary {
	return outputHandleBoundary{
		name:       name,
		root:       root,
		path:       path,
		valid:      []string{"A", "Target_1-test", strings.Repeat("a", 128)},
		malformed:  []string{"target/ref", "target id", "tárget", strings.Repeat("a", 129)},
		allowEmpty: allowEmpty,
	}
}

func outputSchemaAtPath(t *testing.T, schema map[string]any, path []string) map[string]any {
	t.Helper()
	for _, part := range path {
		if part == "[]" {
			items, ok := schema["items"].(map[string]any)
			if !ok {
				t.Fatalf("schema path %q has no array items", strings.Join(path, "."))
			}
			schema = items
			continue
		}
		optional := strings.HasSuffix(part, "?")
		part = strings.TrimSuffix(part, "?")
		properties, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("schema path %q has no object properties", strings.Join(path, "."))
		}
		if !optional && !requiredOutputField(schema, part) {
			t.Fatalf("schema path %q does not require field %q", strings.Join(path, "."), part)
		}
		child, ok := properties[part].(map[string]any)
		if !ok {
			t.Fatalf("schema path %q is missing property %q", strings.Join(path, "."), part)
		}
		schema = child
	}
	return schema
}

func requiredOutputField(schema map[string]any, name string) bool {
	required, ok := schema["required"].([]string)
	if !ok {
		return false
	}
	for _, field := range required {
		if field == name {
			return true
		}
	}
	return false
}

func writeFixture(t *testing.T, name string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	path := "../../testdata/contracts/" + name
	if *updateFixtures {
		if err = os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			t.Fatalf("updated %s; rerun without -update-fixtures", name)
		})
		return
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
