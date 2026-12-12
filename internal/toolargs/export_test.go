package toolargs

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// TestNamesExposeTheFrozenSortedInventory pins the exported wrapper to the
// same 75-tool registry the frozen input-schema fixture describes.
func TestNamesExposeTheFrozenSortedInventory(t *testing.T) {
	names := Names(testLimits())
	if len(names) != 75 {
		t.Fatalf("Names length = %d, want 75", len(names))
	}
	if !slices.IsSorted(names) {
		t.Fatal("Names is not sorted")
	}
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Fatal("Names contains duplicates")
	}
	for _, want := range []contract.ToolName{"targets_list", "ssh_connect", "ssh_execute", "ssh_output_read", "rdp_snapshot", "rdp_output_read"} {
		if _, ok := slices.BinarySearch(names, want); !ok {
			t.Fatalf("Names missing %q", want)
		}
	}
	data, err := os.ReadFile("../../testdata/contracts/input-schemas.json")
	if err != nil {
		t.Fatal(err)
	}
	frozen := map[string]any{}
	if err := json.Unmarshal(data, &frozen); err != nil {
		t.Fatal(err)
	}
	if len(frozen) != len(names) {
		t.Fatalf("fixture has %d names, registry has %d", len(frozen), len(names))
	}
	for _, name := range names {
		if _, ok := frozen[string(name)]; !ok {
			t.Fatalf("registry name %q is absent from the frozen fixture", name)
		}
	}
}

func TestSchemaReturnsBoundedObjectInputs(t *testing.T) {
	for _, name := range Names(testLimits()) {
		schema, err := Schema(name, testLimits())
		if err != nil {
			t.Fatalf("Schema(%q): %v", name, err)
		}
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Fatalf("Schema(%q) is not a closed object: %v", name, schema)
		}
		properties, ok := schema["properties"].(map[string]any)
		if !ok || len(properties) == 0 {
			t.Fatalf("Schema(%q) has no properties", name)
		}
	}
	if _, err := Schema("missing_tool", testLimits()); err == nil {
		t.Fatal("Schema accepted an unknown tool")
	}
	for _, name := range []contract.ToolName{"rdp_snapshot", "ssh_connect"} {
		schema, err := Schema(name, testLimits())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := schema["allOf"]; !ok {
			t.Fatalf("Schema(%q) lost cross-field constraints", name)
		}
	}
}

func TestDecodeFieldsRejectsAmbiguousWireInput(t *testing.T) {
	base := `"connection_id":"` + testID + `","command":"echo hi"`
	cases := []struct{ name, tool, raw string }{
		{"duplicate", "ssh_execute", `{` + base + `,"command":"other"}`},
		{"escaped duplicate", "ssh_execute", `{` + base + `,"comm\u0061nd":"other"}`},
		{"unknown", "ssh_execute", `{` + base + `,"extra":1}`},
		{"null", "ssh_execute", `{` + base + `,"enable_pty":null}`},
		{"trailing", "ssh_execute", `{` + base + `}{}`},
		{"array", "ssh_execute", `[]`},
		{"fraction", "ssh_execute", `{` + base + `,"pty_rows":1.5}`},
		{"negative", "ssh_execute", `{` + base + `,"pty_rows":-1}`},
		{"overflow", "ssh_execute", `{` + base + `,"pty_cols":2147483648}`},
		{"string boolean", "ssh_execute", `{` + base + `,"use_login_shell":"true"}`},
		{"both sources", "ssh_execute", `{` + base + `,"upload_id":"` + testID + `"}`},
		{"neither source", "ssh_execute", `{"connection_id":"` + testID + `"}`},
		{"raw with target", "ssh_connect", `{"target_id":"router","host":"example"}`},
		{"incomplete raw", "ssh_connect", `{"host":"example"}`},
		{"empty target", "ssh_connect", `{"target_id":""}`},
		{"null target", "ssh_connect", `{"target_id":null}`},
		{"upload xor", "rdp_upload_begin", `{"connection_id":"` + testID + `","local_target_ref":"` + testID + `","path":"C:\\x","size_bytes":1,"sha256":"` + testID + testID + `"}`},
		{"rdp xor", "rdp_snapshot", `{"connection_id":"` + testID + `","local_target_ref":"` + testID + `"}`},
		{"chunk alignment", "ssh_upload_chunk", `{"upload_id":"` + testID + `","offset":1,"data_base64":"AQID"}`},
		{"chunk empty", "ssh_upload_chunk", `{"upload_id":"` + testID + `","offset":0,"data_base64":""}`},
		{"chunk padding bits", "ssh_upload_chunk", `{"upload_id":"` + testID + `","offset":0,"data_base64":"AB=="}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeFields(contract.ToolName(tc.tool), []byte(tc.raw), testLimits()); err == nil {
				t.Fatal("accepted invalid wire input")
			}
		})
	}
	if _, err := DecodeFields("missing_tool", []byte(`{}`), testLimits()); err == nil {
		t.Fatal("accepted an unknown tool name")
	}
}

func TestDecodeFieldsNormalizesDocumentedDefaults(t *testing.T) {
	raw := []byte(`{"connection_id":"` + testID + `","command":"echo hi"}`)
	values, err := DecodeFields("ssh_execute", raw, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	wantNumbers := map[string]string{"pty_cols": "80", "pty_rows": "24", "timeout_seconds": "30"}
	for field, want := range wantNumbers {
		got, ok := values[field].(json.Number)
		if !ok || string(got) != want {
			t.Fatalf("%s = %v, want json.Number(%q)", field, values[field], want)
		}
	}
	for _, field := range []string{"use_login_shell", "enable_pty"} {
		if got, ok := values[field].(bool); !ok || got {
			t.Fatalf("%s = %v, want false", field, values[field])
		}
	}
	if values["command"] != "echo hi" {
		t.Fatalf("command = %v", values["command"])
	}
	if _, ok := values["upload_id"]; ok {
		t.Fatal("absent upload_id was materialized")
	}

	values, err = DecodeFields("rdp_snapshot", []byte(`{"connection_id":"`+testID+`"}`), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if values["use_vision"] != true || values["quality"] != json.Number("75") {
		t.Fatalf("rdp_snapshot defaults = %v", values)
	}
	if values["connection_id"] != testID {
		t.Fatalf("connection_id = %v", values["connection_id"])
	}
}
