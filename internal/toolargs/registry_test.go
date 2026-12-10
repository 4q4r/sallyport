package toolargs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/4q4r/sallyport/internal/contract"
)

func contractToolName(s string) contract.ToolName { return contract.ToolName(s) }

var updateFixtures = flag.Bool("update-fixtures", false, "rewrite testdata/contracts/input-schemas.json")

func TestSourceInventoryAndNamespace(t *testing.T) {
	data, err := os.ReadFile("../../testdata/contracts/source-inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		CapabilityCount     int `json:"capability_count"`
		PropertyOccurrences int `json:"property_occurrences"`
		Capabilities        []struct {
			Source string `json:"source_capability"`
			Name   string `json:"name"`
			Type   string `json:"argument_type"`
			Fields []struct {
				Source string `json:"source_field"`
				New    string `json:"new_field"`
				Status string `json:"status"`
			} `json:"fields"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	specs := specifications(testLimits())
	if len(specs) != 75 || inventory.CapabilityCount != 45 || len(inventory.Capabilities) != 45 || inventory.PropertyOccurrences != 110 {
		t.Fatal("inventory count drift")
	}
	count := 0
	seen := map[string]bool{}
	for _, item := range inventory.Capabilities {
		t.Run(item.Source, func(t *testing.T) {
			spec, ok := specs[contractToolName(item.Name)]
			if !ok || spec.source != item.Source || reflect.TypeOf(spec.args).Name() != item.Type {
				t.Fatal("source/type mapping drift")
			}
			if seen[item.Name] {
				t.Fatal("duplicate capability")
			}
			seen[item.Name] = true
			for _, field := range item.Fields {
				if _, ok := spec.fields[field.New]; !ok {
					t.Errorf("lost source field %s", field.Source)
				}
				if field.Source == "timeout" {
					want := "timeout_seconds"
					if item.Source == "PortCheck" {
						want = "connect_timeout_seconds"
					}
					if field.New != want || field.Status != "renamed" {
						t.Error("timeout migration drift")
					}
				}
			}
		})
		count += len(item.Fields)
	}
	if count != 110 {
		t.Fatal("source property occurrence drift")
	}
	data, err = os.ReadFile("../../testdata/contracts/namespace-inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err = json.Unmarshal(data, &extra); err != nil {
		t.Fatal(err)
	}
	if len(extra.Tools) != 30 {
		t.Fatal("additional namespace drift")
	}
	for _, item := range extra.Tools {
		if _, ok := specs[contractToolName(item.Name)]; !ok || seen[item.Name] {
			t.Errorf("invalid additional name %s", item.Name)
		}
		seen[item.Name] = true
	}
	if len(seen) != 75 {
		t.Fatal("final namespace incomplete")
	}
}

func TestSSHOptionInventory(t *testing.T) {
	data, err := os.ReadFile("../../testdata/contracts/ssh-option-inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Retained map[string]any `json:"retained_options"`
		Removed  []string       `json:"removed_truncation"`
	}
	if err = json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	if len(inventory.Retained) != 4 {
		t.Fatal("ssh option inventory incomplete")
	}
	spec := specifications(testLimits())["ssh_execute"]
	for name := range inventory.Retained {
		if _, ok := spec.fields[name]; !ok {
			t.Fatalf("lost shell/pty option %s", name)
		}
	}
	for _, name := range inventory.Removed {
		if _, ok := spec.fields[name]; ok {
			t.Fatalf("truncation knob reintroduced: %s", name)
		}
	}
}

func TestDocumentedRDPDefaults(t *testing.T) {
	defaults := map[string]map[string]any{
		"rdp_snapshot": {"use_vision": true, "quality": json.Number("75"), "max_width": json.Number("0"), "monitor": json.Number("0"), "left": json.Number("0"), "top": json.Number("0"), "right": json.Number("0"), "bottom": json.Number("0")},
		"rdp_type":     {"x": json.Number("0"), "y": json.Number("0"), "clear": false, "press_enter": false},
		"rdp_scroll":   {"x": json.Number("0"), "y": json.Number("0"), "horizontal": false},
		"rdp_move":     {"drag": false, "start_x": json.Number("0"), "start_y": json.Number("0"), "duration": json.Number("0.3")},
		"rdp_wait":     {"seconds": json.Number("1")}, "rdp_app": {"action": "launch", "args": ""},
		"rdp_file_list": {"path": ".", "show_hidden": false}, "rdp_file_search": {"path": ".", "recursive": true, "limit": json.Number("50")},
		"rdp_port_check": {"connect_timeout_seconds": json.Number("5")}, "rdp_get_task_status": {"task_id": "", "limit": json.Number("50")},
	}
	for name, expected := range defaults {
		schema, err := schemaFor(contractToolName(name), testLimits())
		if err != nil {
			t.Fatal(err)
		}
		fields := schema["properties"].(map[string]any)
		for field, want := range expected {
			property := fields[field].(map[string]any)
			got, ok := property["default"]
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("%s.%s default=%#v want %#v", name, field, got, want)
			}
		}
	}
}

func TestRegistryTypePublishedSchemaAndRuntime(t *testing.T) {
	data, err := os.ReadFile("../../testdata/contracts/input-schemas.json")
	if err != nil {
		t.Fatal(err)
	}
	schemas := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &schemas); err != nil {
		t.Fatal(err)
	}
	var published jsonschema.Schema
	if err := json.Unmarshal(schemas["rdp_reg_write"], &published); err != nil {
		t.Fatal(err)
	}
	schema, err := published.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, spelling, want string
		omit                 bool
	}{
		{name: "omitted_default", want: "REG_SZ", omit: true},
		{name: "long_s", spelling: "REG_ſZ"},
		{name: "long_s_expand", spelling: "REG_EXPAND_ſZ"},
		{name: "long_s_multi", spelling: "REG_MULTI_ſZ"},
		{name: "fullwidth", spelling: "ＲＥＧ_ＳＺ"},
		{name: "empty"},
		{name: "leading_space", spelling: " REG_SZ"},
		{name: "trailing_space", spelling: "REG_SZ "},
		{name: "trailing_newline", spelling: "REG_SZ\n"},
		{name: "unknown_type", spelling: "REG_NONE"},
		{name: "wrong_separator", spelling: "REG-SZ"},
	}
	for _, spelling := range []struct{ upper, lower, mixed string }{
		{upper: "REG_SZ", lower: "reg_sz", mixed: "rEg_sZ"},
		{upper: "REG_EXPAND_SZ", lower: "reg_expand_sz", mixed: "rEg_ExPaNd_sZ"},
		{upper: "REG_DWORD", lower: "reg_dword", mixed: "rEg_dWoRd"},
		{upper: "REG_QWORD", lower: "reg_qword", mixed: "rEg_qWoRd"},
		{upper: "REG_BINARY", lower: "reg_binary", mixed: "rEg_bInArY"},
		{upper: "REG_MULTI_SZ", lower: "reg_multi_sz", mixed: "rEg_mUlTi_sZ"},
	} {
		for _, value := range []string{spelling.upper, spelling.lower, spelling.mixed} {
			cases = append(cases, struct {
				name, spelling, want string
				omit                 bool
			}{name: value, spelling: value, want: spelling.upper})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// This endpoint ID is synthetic and used only by the contract tests.
			value := map[string]any{"connection_id": testID, "key": `HKCU\Software`, "value_name": "", "data": "00"}
			regType := Optional[string]{Present: !tc.omit, Value: tc.spelling}
			if tc.omit {
				regType.Value = "REG_SZ"
			} else {
				value["reg_type"] = tc.spelling
			}
			wantValid := tc.want != ""
			if err := schema.Validate(value); (err == nil) != wantValid {
				t.Errorf("published schema accepted=%v want=%v: %v", err == nil, wantValid, err)
			}
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			req, err := DecodeRDP("rdp_reg_write", raw, testLimits())
			if (err == nil) != wantValid {
				t.Errorf("decode accepted=%v want=%v: %v", err == nil, wantValid, err)
			}
			if err == nil {
				args := req.Arguments.(RegWriteArgs)
				if args.RegType.Value != tc.want || args.RegType.Present != !tc.omit {
					t.Errorf("decoded registry type=%#v want=%q present=%v", args.RegType, tc.want, !tc.omit)
				}
				if err := ValidateRDP(req, testLimits()); err != nil {
					t.Errorf("normalized request rejected: %v", err)
				}
			}
			direct := RDPRequest{
				Name: "rdp_reg_write", Endpoint: contract.Endpoint{ConnectionID: testID},
				Arguments: RegWriteArgs{Key: `HKCU\Software`, ValueName: "", Data: "00", RegType: regType},
			}
			if err := ValidateRDP(direct, testLimits()); (err == nil) != wantValid {
				t.Errorf("direct validation accepted=%v want=%v: %v", err == nil, wantValid, err)
			}
			if direct.Arguments.(RegWriteArgs).RegType != regType {
				t.Error("direct validation mutated registry type")
			}
		})
	}
}

func TestIF1Declarations(t *testing.T) {
	for _, pkg := range []string{"contract", "toolargs"} {
		t.Run(pkg, func(t *testing.T) {
			want, err := os.ReadFile("../../testdata/contracts/if1-" + pkg + ".go.txt")
			if err != nil {
				t.Fatal(err)
			}
			actual, err := os.ReadFile(filepath.Join("..", pkg, "types.go"))
			if err != nil {
				t.Fatal(err)
			}
			wantTypes := typeSignatures(t, want)
			gotTypes := typeSignatures(t, actual)
			if !reflect.DeepEqual(gotTypes, wantTypes) {
				for name, w := range wantTypes {
					if gotTypes[name] != w {
						t.Errorf("%s signature: got %s want %s", name, gotTypes[name], w)
					}
				}
				for name := range gotTypes {
					if _, ok := wantTypes[name]; !ok {
						t.Errorf("unexpected exported type %s", name)
					}
				}
			}
		})
	}
}

func typeSignatures(t *testing.T, data []byte) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "input.go", data, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.TypeSpec)
		if !ok {
			return true
		}
		if body, ok := spec.Type.(*ast.StructType); ok {
			fields := []*ast.Field{}
			for _, field := range body.Fields.List {
				for _, name := range field.Names {
					fields = append(fields, &ast.Field{Names: []*ast.Ident{ast.NewIdent(name.Name)}, Type: field.Type})
				}
			}
			body.Fields.List = fields
		}
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, spec.Type); err != nil {
			t.Fatal(err)
		}
		out[spec.Name.Name] = strings.Join(strings.Fields(b.String()), " ")
		return false
	})
	return out
}

func TestSchemaFixtures(t *testing.T) {
	schemas := map[string]any{}
	for name := range specifications(testLimits()) {
		schema, err := schemaFor(name, testLimits())
		if err != nil {
			t.Fatal(err)
		}
		schemas[string(name)] = schema
	}
	data, err := json.MarshalIndent(schemas, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	path := "../../testdata/contracts/input-schemas.json"
	if *updateFixtures {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("updated input-schemas.json; rerun without -update-fixtures")
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strconv.IntSize == 32 {
		var canonical map[string]map[string]any
		decoder := json.NewDecoder(bytes.NewReader(want))
		decoder.UseNumber()
		if err := decoder.Decode(&canonical); err != nil {
			t.Fatal(err)
		}
		for _, schema := range canonical {
			props, ok := schema["properties"].(map[string]any)
			if !ok {
				t.Fatal("invalid schema properties")
			}
			if field, ok := props["handle"].(map[string]any); ok {
				field["maximum"] = json.Number("4294967295")
			}
		}
		want, err = json.MarshalIndent(canonical, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, '\n')
	}
	if !bytes.Equal(want, data) {
		t.Fatal("input schemas drift; regenerate explicitly")
	}
}

func TestValidateFieldsDeterministicError(t *testing.T) {
	limits := testLimits()
	ssh := specifications(limits)["ssh_execute"]
	output := specifications(limits)["rdp_output_read"]
	empty := map[string]any{}
	values, err := strictObject([]byte(`{"connection_id":"`+strings.Repeat("A", 32)+`","command":"echo hi","timeout_seconds":9000}`), ssh, limits)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		spec   toolSpec
		values map[string]any
		want   string
	}{
		{
			name:   "unknown properties",
			spec:   ssh,
			values: map[string]any{"zzz": "value", "aaa": true},
			want:   `arguments: unknown property "aaa"`,
		},
		{
			name:   "missing required fields",
			spec:   output,
			values: empty,
			want:   "cursor: required field",
		},
		{
			name:   "invalid fields",
			spec:   ssh,
			values: values,
			want:   "connection_id: expected 32 lowercase hex characters",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for range 200 {
				_, err := validateFields(tc.spec, tc.values, limits)
				if err == nil || err.Error() != tc.want {
					t.Fatalf("validateFields error = %v, want %q", err, tc.want)
				}
			}
		})
	}
}

func TestArgumentBudgetDeterministicError(t *testing.T) {
	limits := testLimits()
	ssh := specifications(limits)["ssh_execute"]
	wire, err := strictObject([]byte(`{"connection_id":{"a":1},"command":{"b":2}}`), ssh, limits)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name:   "wire unsupported field types",
			values: wire,
			want:   "command: unsupported field type",
		},
		{
			name:   "invalid utf-8 values",
			values: map[string]any{"connection_id": "\xff", "command": "\xfe"},
			want:   "command: invalid utf-8",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for range 200 {
				_, err := validateFields(ssh, tc.values, limits)
				if err == nil || err.Error() != tc.want {
					t.Fatalf("validateFields error = %v, want %q", err, tc.want)
				}
			}
		})
	}
}

func TestSpecificationsCache(t *testing.T) {
	base := testLimits()
	first := specifications(base)
	second := specifications(base)
	if reflect.ValueOf(first).Pointer() != reflect.ValueOf(second).Pointer() {
		t.Fatal("equal limits returned different specification maps")
	}
	other := base
	other.ListItemsMax++
	third := specifications(other)
	if reflect.ValueOf(third).Pointer() == reflect.ValueOf(first).Pointer() {
		t.Fatal("differing limits returned the same specification map")
	}
	if got := third["rdp_get_running_tasks"].fields["limit"].max; got != float64(other.ListItemsMax) {
		t.Fatalf("differing limits not applied: limit max = %v, want %v", got, float64(other.ListItemsMax))
	}
	if got := first["rdp_get_running_tasks"].fields["limit"].max; got != float64(base.ListItemsMax) {
		t.Fatalf("base specifications changed: limit max = %v, want %v", got, float64(base.ListItemsMax))
	}
}

func TestSpecificationsCacheConcurrent(t *testing.T) {
	limits := testLimits()
	limits.ListItemsMax += 37
	const goroutines, iterations = 32, 100
	results := make(chan uintptr, goroutines)
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			first := reflect.ValueOf(specifications(limits)).Pointer()
			for range iterations {
				if got := reflect.ValueOf(specifications(limits)).Pointer(); got != first {
					t.Errorf("cache returned different maps: %x != %x", got, first)
					return
				}
			}
			results <- first
		}()
	}
	wg.Wait()
	close(results)
	want := uintptr(0)
	for got := range results {
		if want == 0 {
			want = got
			continue
		}
		if got != want {
			t.Fatalf("concurrent cache returned different maps: %x != %x", got, want)
		}
	}
}

func TestAdditionalToolPolicyAndExactIntegers(t *testing.T) {
	limits := testLimits()
	limits.Input.MaxUploadBytes = 9007199254740992
	spec := specifications(limits)["ssh_upload_begin"]
	values, err := strictObject([]byte(`{"connection_id":"`+testID+`","size_bytes":9007199254740993,"sha256":"`+strings.Repeat("0", 64)+`"}`), spec, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = validateFields(spec, values, limits); err == nil {
		t.Fatal("int64 bound rounded through float64")
	}
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"ssh_connect", `{"target_id":"profile"}`, true},
		{"ssh_connect", `{"target_id":"profile","host":"host"}`, false},
		{"ssh_connect", `{"host":"host","username":"user","credential_ref":"cred"}`, true},
		{"ssh_connect", `{"host":"host","username":"user","password":"no"}`, false},
		{"ssh_jobs_resume", `{"connection_id":"` + testID + `","job_ids":["` + testID + `"]}`, true},
		{"ssh_jobs_resume", `{"connection_id":"` + testID + `","job_ids":["` + testID + `","` + testID + `"]}`, false},
		{"rdp_upload_chunk", `{"upload_id":"` + testID + `","offset":1,"data_base64":"Zg=="}`, false},
		{"rdp_upload_chunk", `{"upload_id":"` + testID + `","offset":0,"data_base64":"Zg=="}`, true},
		{"rdp_upload_chunk", `{"upload_id":"` + testID + `","offset":0,"data_base64":""}`, false},
	} {
		t.Run(tc.name+tc.raw, func(t *testing.T) {
			spec := specifications(testLimits())[contract.ToolName(tc.name)]
			values, err := strictObject([]byte(tc.raw), spec, testLimits())
			if err == nil {
				_, err = validateFields(spec, values, testLimits())
			}
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestUploadChunkSchemaMatchesRuntimeBoundaries(t *testing.T) {
	limits := testLimits()
	limits.Input.ChunkBytes = 65535
	limits.Input.MaxUploadBytes = limits.Input.ChunkBytes * 4
	const wantEncodedMax = 87380 // ceil(65535/3)*4
	for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
		t.Run(string(name), func(t *testing.T) {
			schema, err := schemaFor(name, limits)
			if err != nil {
				t.Fatal(err)
			}
			fields := schema["properties"].(map[string]any)
			dataSchema := fields["data_base64"].(map[string]any)
			offsetSchema := fields["offset"].(map[string]any)
			if dataSchema["minLength"] != 4 || dataSchema["maxLength"] != wantEncodedMax {
				t.Fatalf("data_base64 bounds: %#v", dataSchema)
			}
			if offsetSchema["maximum"] != limits.Input.MaxUploadBytes || offsetSchema["multipleOf"] != limits.Input.ChunkBytes {
				t.Fatalf("offset bounds: %#v", offsetSchema)
			}

			sizes := []int64{0, 1, limits.Input.ChunkBytes, limits.Input.ChunkBytes + 1}
			offsets := []int64{0, limits.Input.ChunkBytes, limits.Input.ChunkBytes + 1, limits.Input.MaxUploadBytes, limits.Input.MaxUploadBytes + 1}
			spec := specifications(limits)[name]
			for _, size := range sizes {
				encoded := base64.StdEncoding.EncodeToString(make([]byte, int(size)))
				for _, offset := range offsets {
					value := map[string]any{"upload_id": testID, "data_base64": encoded, "offset": offset}
					schemaOK := schemaAcceptsChunk(schema, value)
					runtimeOK := runtimeAcceptsChunk(spec, value, limits)
					if schemaOK != runtimeOK {
						t.Errorf("size=%d offset=%d schema=%v runtime=%v", size, offset, schemaOK, runtimeOK)
					}
				}
			}
		})
	}
}

func TestUploadChunkDecodedSizeBoundary(t *testing.T) {
	for _, limit := range []struct {
		name string
		size int
	}{
		{"one_byte", 1},
		{"two_bytes", 2},
		{"three_bytes", 3},
		{"multiple_of_three", 65535},
		{"default", int(testLimits().Input.ChunkBytes)},
		{"remainder_two", 65537},
	} {
		t.Run(limit.name, func(t *testing.T) {
			limits := testLimits()
			limits.Input.ChunkBytes = int64(limit.size)
			specs := specifications(limits)
			for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
				t.Run(string(name), func(t *testing.T) {
					schema := resolveChunkSchema(t, name, limits)
					for _, tc := range []struct {
						name string
						size int
					}{
						{"empty", 0}, {"one_byte", 1}, {"below_cap", limit.size - 1}, {"at_cap", limit.size},
						{"one_over", limit.size + 1}, {"two_over", limit.size + 2}, {"three_over", limit.size + 3},
					} {
						t.Run(tc.name, func(t *testing.T) {
							encoded := base64.StdEncoding.EncodeToString(make([]byte, tc.size))
							value := map[string]any{"upload_id": testID, "offset": int64(0), "data_base64": encoded}
							want := tc.size > 0 && tc.size <= limit.size
							if err := schema.Validate(value); (err == nil) != want {
								t.Errorf("schema accepted=%v want %v", err == nil, want)
							}
							if got := runtimeAcceptsChunk(specs[name], value, limits); got != want {
								t.Errorf("runtime accepted=%v want %v", got, want)
							}
							if tc.size == limit.size && tc.size%3 != 0 {
								padding := 3 - tc.size%3
								value["data_base64"] = encoded[:len(encoded)-padding-1] + "B" + strings.Repeat("=", padding)
								if err := schema.Validate(value); err != nil {
									t.Errorf("schema rejected structurally valid pad bits: %v", err)
								}
								if runtimeAcceptsChunk(specs[name], value, limits) {
									t.Error("runtime accepted noncanonical pad bits at the decoded cap")
								}
							}
						})
					}
				})
			}
		})
	}
}

func TestUploadChunkSmallerArgumentCap(t *testing.T) {
	limits := testLimits()
	limits.MaxArgumentBytes = 128
	specs := specifications(limits)
	for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
		t.Run(string(name), func(t *testing.T) {
			schema := resolveChunkSchema(t, name, limits)
			for _, tc := range []struct {
				name      string
				size      int
				schemaOK  bool
				runtimeOK bool
			}{
				{"below_both_caps", 3, true, true},
				{"last_full_quartet", 96, true, false},
				{"over_encoded_cap", 97, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					encoded := base64.StdEncoding.EncodeToString(make([]byte, tc.size))
					value := map[string]any{"upload_id": testID, "offset": int64(0), "data_base64": encoded}
					if err := schema.Validate(value); (err == nil) != tc.schemaOK {
						t.Errorf("schema accepted=%v want %v", err == nil, tc.schemaOK)
					}
					if got := runtimeAcceptsChunk(specs[name], value, limits); got != tc.runtimeOK {
						t.Errorf("runtime accepted=%v want %v", got, tc.runtimeOK)
					}
				})
			}
		})
	}
}

func TestUploadChunkClampedEncodedCap(t *testing.T) {
	limits := testLimits()
	const maxInt32 = 1<<31 - 1
	limits.MaxArgumentBytes = 1<<63 - 1
	limits.Input.ChunkBytes = 1<<63 - 1
	for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
		t.Run(string(name), func(t *testing.T) {
			schema, err := schemaFor(name, limits)
			if err != nil {
				t.Fatal(err)
			}
			dataSchema := schema["properties"].(map[string]any)["data_base64"].(map[string]any)
			if got := dataSchema["maxLength"]; got != maxInt32 {
				t.Errorf("maxLength=%v want %d", got, maxInt32)
			}
			if _, ok := dataSchema["if"]; ok {
				t.Error("no attainable quartet at the clamped encoded length requires padding")
			}
			resolved := resolveChunkSchema(t, name, limits)
			value := map[string]any{"upload_id": testID, "offset": int64(0), "data_base64": "Zm9v"}
			if err := resolved.Validate(value); err != nil {
				t.Errorf("schema rejected a full quartet: %v", err)
			}
			if !runtimeAcceptsChunk(specifications(limits)[name], value, limits) {
				t.Error("runtime rejected a full quartet")
			}
		})
	}
}

func resolveChunkSchema(t *testing.T, name contract.ToolName, limits contract.Limits) *jsonschema.Resolved {
	t.Helper()
	schema, err := schemaFor(name, limits)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var published jsonschema.Schema
	if err := json.Unmarshal(data, &published); err != nil {
		t.Fatal(err)
	}
	resolved, err := published.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestUploadChunkSchemaMaximumBoundary(t *testing.T) {
	limits := testLimits()
	limits.Input.ChunkBytes = 1
	limits.Input.MaxUploadBytes = 1 << 53
	for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
		t.Run(string(name), func(t *testing.T) {
			schema, err := schemaFor(name, limits)
			if err != nil {
				t.Fatal(err)
			}
			fields := schema["properties"].(map[string]any)
			offsetSchema := fields["offset"].(map[string]any)
			if got := offsetSchema["maximum"]; got != limits.Input.MaxUploadBytes {
				t.Fatalf("offset maximum=%v want %d", got, limits.Input.MaxUploadBytes)
			}
			if offsetSchema["multipleOf"] != int64(1) {
				t.Fatalf("offset multipleOf=%v want 1", offsetSchema["multipleOf"])
			}

			spec := specifications(limits)[name]
			for _, offset := range []int64{limits.Input.MaxUploadBytes, limits.Input.MaxUploadBytes + 1} {
				value := map[string]any{"upload_id": testID, "data_base64": "Zg==", "offset": offset}
				schemaOK := schemaAcceptsChunk(schema, value)
				runtimeOK := runtimeAcceptsChunk(spec, value, limits)
				if schemaOK != runtimeOK {
					t.Errorf("offset=%d schema=%v runtime=%v", offset, schemaOK, runtimeOK)
				}
				if schemaOK != (offset == limits.Input.MaxUploadBytes) {
					t.Errorf("offset=%d schema acceptance=%v", offset, schemaOK)
				}
			}
		})
	}
}

func TestStringSchemaAndRuntimeUseUnicodeCodePoints(t *testing.T) {
	field := fieldSpec{kind: "string", minLength: 1, maxLength: 3}
	if _, err := field.validate("éé"); err != nil {
		t.Fatalf("two code points within maxLength rejected: %v", err)
	}
	if _, err := field.validate("四四四四"); err == nil {
		t.Fatal("four code points exceeded maxLength but were accepted")
	}

	limits := testLimits()
	schema, err := schemaFor("ssh_connect", limits)
	if err != nil {
		t.Fatal(err)
	}
	host := schema["properties"].(map[string]any)["host"].(map[string]any)
	if _, ok := host["maxLength"].(int); !ok {
		t.Fatalf("schema maxLength has unexpected type: %#v", host["maxLength"])
	}
	if !schemaAcceptsString(map[string]any{"maxLength": 3}, "éé") {
		t.Fatal("schema helper rejected two code points within maxLength 3")
	}
	if schemaAcceptsString(map[string]any{"maxLength": 3}, "四四四四") {
		t.Fatal("schema helper accepted four code points with maxLength 3")
	}
}

func TestNonblankStringSchemaMatchesRuntimeWhitespace(t *testing.T) {
	limits := testLimits()
	schema, err := schemaFor("ssh_connect", limits)
	if err != nil {
		t.Fatal(err)
	}
	host := schema["properties"].(map[string]any)["host"].(map[string]any)
	field := specifications(limits)["ssh_connect"].fields["host"]
	blankRule := host["allOf"].([]any)[0].(map[string]any)
	pattern := blankRule["pattern"].(string)
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("invalid schema whitespace pattern %q: %v", pattern, err)
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		value := string(r)
		wantNonblank := strings.TrimSpace(value) != ""
		if got := compiled.MatchString(value); got != wantNonblank {
			t.Fatalf("schema whitespace predicate disagrees with strings.TrimSpace at U+%04X: got nonblank=%v want %v", r, got, wantNonblank)
		}
		_, runtimeErr := field.validate(value)
		if got := runtimeErr == nil; got != wantNonblank {
			t.Fatalf("runtime whitespace predicate disagrees with strings.TrimSpace at U+%04X: got nonblank=%v want %v", r, got, wantNonblank)
		}
	}

	exactContent := fieldSpec{kind: "string", minLength: 1, maxLength: 3, exactContent: true}
	if _, err := exactContent.validate(" "); err != nil {
		t.Fatalf("exact-content whitespace was changed into a blank rejection: %v", err)
	}
}

func TestBase64SchemaAssertionAndRuntimeBoundary(t *testing.T) {
	limits := testLimits()
	for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
		t.Run(string(name), func(t *testing.T) {
			schema, err := schemaFor(name, limits)
			if err != nil {
				t.Fatal(err)
			}
			spec := specifications(limits)[name]
			for _, tc := range []struct {
				name      string
				encoded   string
				schemaOK  bool
				runtimeOK bool
			}{
				{name: "invalid alphabet", encoded: "!!!!"},
				{name: "invalid padding placement", encoded: "AA=A"},
				{name: "excess padding", encoded: "A==="},
				{name: "canonical padded", encoded: "Zg==", schemaOK: true, runtimeOK: true},
				{name: "canonical unpadded full group", encoded: "Zm9v", schemaOK: true, runtimeOK: true},
				{name: "empty staged chunk", encoded: ""},
				// JSON Schema regex validates alphabet and padding structure, but strict pad-bit canonicality remains a runtime check.
				{name: "noncanonical pad bits", encoded: "Zh==", schemaOK: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					value := map[string]any{"upload_id": testID, "offset": int64(0), "data_base64": tc.encoded}
					if got := schemaAcceptsChunk(schema, value); got != tc.schemaOK {
						t.Errorf("schema acceptance=%v want %v", got, tc.schemaOK)
					}
					if got := runtimeAcceptsChunk(spec, value, limits); got != tc.runtimeOK {
						t.Errorf("runtime acceptance=%v want %v", got, tc.runtimeOK)
					}
				})
			}
		})
	}

	directSchema, err := schemaFor("rdp_file_upload", limits)
	if err != nil {
		t.Fatal(err)
	}
	property := directSchema["properties"].(map[string]any)["data_base64"].(map[string]any)
	if !schemaAcceptsString(property, "") {
		t.Fatal("zero-byte direct upload must remain valid in schema")
	}
}

func TestUploadChunkNonpositivePolicyFails(t *testing.T) {
	for _, chunkBytes := range []int64{0, -1} {
		limits := testLimits()
		limits.Input.ChunkBytes = chunkBytes
		for _, name := range []contract.ToolName{"ssh_upload_chunk", "rdp_upload_chunk"} {
			if _, err := schemaFor(name, limits); err == nil {
				t.Errorf("%s schema accepted ChunkBytes=%d", name, chunkBytes)
			}
			spec := specifications(limits)[name]
			if runtimeAcceptsChunk(spec, map[string]any{"upload_id": testID, "offset": int64(0), "data_base64": "Zg=="}, limits) {
				t.Errorf("%s runtime accepted ChunkBytes=%d", name, chunkBytes)
			}
		}
	}
}

func runtimeAcceptsChunk(spec toolSpec, value map[string]any, limits contract.Limits) bool {
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	values, err := strictObject(raw, spec, limits)
	if err == nil {
		_, err = validateFields(spec, values, limits)
	}
	return err == nil
}

func schemaAcceptsChunk(schema map[string]any, value map[string]any) bool {
	if !schemaAccepts(schema, value) {
		return false
	}
	fields := schema["properties"].(map[string]any)
	for name, raw := range value {
		field := fields[name].(map[string]any)
		switch value := raw.(type) {
		case string:
			if !schemaAcceptsString(field, value) {
				return false
			}
		case int64:
			if max, ok := field["maximum"].(int64); ok && value > max {
				return false
			}
			if multiple, ok := field["multipleOf"].(int64); ok && multiple > 0 && value%multiple != 0 {
				return false
			}
		}
	}
	return true
}

func schemaAcceptsString(schema map[string]any, value string) bool {
	if min, ok := schema["minLength"].(int); ok && len([]rune(value)) < min {
		return false
	}
	if max, ok := schema["maxLength"].(int); ok && len([]rune(value)) > max {
		return false
	}
	if pattern, ok := schema["pattern"].(string); ok {
		matched, err := regexp.MatchString(pattern, value)
		if err != nil || !matched {
			return false
		}
	}
	if enum, ok := schema["enum"].([]string); ok {
		found := false
		for _, candidate := range enum {
			found = found || value == candidate
		}
		if !found {
			return false
		}
	}
	if clauses, ok := schema["allOf"].([]any); ok {
		for _, raw := range clauses {
			clause, ok := raw.(map[string]any)
			if !ok || !schemaAcceptsString(clause, value) {
				return false
			}
		}
	}
	return true
}

func TestSchemaSelectorAlternatives(t *testing.T) {
	cases := []struct {
		tool, fields string
		valid        bool
	}{
		{"rdp_click", `"connection_id":"` + testID + `","x":0,"y":0`, true},
		{"rdp_click", `"connection_id":"` + testID + `","element":1`, true},
		{"rdp_click", `"connection_id":"` + testID + `","x":0`, false},
		{"rdp_click", `"connection_id":"` + testID + `","x":0,"y":0,"element":1`, false},
		{"rdp_file_upload", `"connection_id":"` + testID + `","path":"x","data_base64":""`, true},
		{"rdp_file_upload", `"connection_id":"` + testID + `","path":"x","data_base64":"","local_path":"x"`, false},
		{"rdp_app", `"connection_id":"` + testID + `","name":"x"`, true},
		{"rdp_app", `"connection_id":"` + testID + `","action":"resize","handle":1,"width":1,"height":1`, true},
		{"rdp_app", `"connection_id":"` + testID + `","action":"resize","handle":1,"width":1`, false},
		{"rdp_move", `"connection_id":"` + testID + `","x":0,"y":0,"drag":true`, false},
		{"rdp_get_task_status", `"task_id":"` + testID + `"`, true},
		{"rdp_get_task_status", `"task_id":"` + testID + `","connection_id":"` + testID + `"`, false},
		{"rdp_get_task_status", `"task_id":"","connection_id":"` + testID + `"`, true},
		{"rdp_get_task_status", `"task_id":""`, false},
		{"ssh_connect", `"target_id":"profile"`, true},
		{"ssh_connect", `"target_id":"profile","host":"host"`, false},
		{"ssh_connect", `"host":"host","username":"user","credential_ref":"cred"`, true},
		{"ssh_connect", `"host":"host","credential_ref":"cred"`, false},
		{"ssh_execute", `"connection_id":"` + testID + `","command":"x","enable_pty":false`, true},
		{"ssh_execute", `"connection_id":"` + testID + `","command":"x","upload_id":"` + testID + `"`, false},
	}
	for i, tc := range cases {
		t.Run(tc.tool+"/"+string(rune('a'+i)), func(t *testing.T) {
			schema, err := schemaFor(contractToolName(tc.tool), testLimits())
			if err != nil {
				t.Fatal(err)
			}
			var value map[string]any
			if err := json.Unmarshal([]byte("{"+tc.fields+"}"), &value); err != nil {
				t.Fatal(err)
			}
			if got := schemaAccepts(schema, value); got != tc.valid {
				t.Fatalf("schema validity got %v want %v", got, tc.valid)
			}
		})
	}
}

// This focused schema evaluator covers the selector combinators emitted above;
// it tests their public JSON meaning independently of runtime crossValidate.
func TestRegistryTypeSchemaCaseNormalization(t *testing.T) {
	schema, err := schemaFor("rdp_reg_write", testLimits())
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(`{"connection_id":"`+testID+`","key":"HKCU","value_name":"","data":"1","reg_type":"reg_dword"}`), &value); err != nil {
		t.Fatal(err)
	}
	if !schemaAccepts(schema, value) {
		t.Fatal("case-insensitive source enum rejected by schema")
	}
}

func schemaAccepts(schema map[string]any, value map[string]any) bool {
	if req, ok := schema["required"].([]string); ok {
		for _, key := range req {
			if _, ok := value[key]; !ok {
				return false
			}
		}
	}
	if fields, ok := schema["properties"].(map[string]any); ok {
		if schema["additionalProperties"] == false {
			for key := range value {
				if _, ok := fields[key]; !ok {
					return false
				}
			}
		}
		for key, s := range fields {
			v, ok := value[key]
			if !ok {
				continue
			}
			field, ok := s.(map[string]any)
			if !ok {
				return false
			}
			if constant, ok := field["const"]; ok && constant != v {
				return false
			}
			if str, ok := v.(string); ok {
				if !schemaAcceptsString(field, str) {
					return false
				}
			} else if _, hasStringAssertion := field["minLength"]; hasStringAssertion {
				return false
			}
		}
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		if rules, ok := schema[key].([]any); ok {
			count := 0
			for _, rule := range rules {
				child, ok := rule.(map[string]any)
				if !ok {
					return false
				}
				if schemaAccepts(child, value) {
					count++
				}
			}
			if key == "allOf" && count != len(rules) || key == "oneOf" && count != 1 || key == "anyOf" && count == 0 {
				return false
			}
		}
	}
	if rule, ok := schema["not"].(map[string]any); ok && schemaAccepts(rule, value) {
		return false
	}
	if rule, ok := schema["if"].(map[string]any); ok {
		branch := "else"
		if schemaAccepts(rule, value) {
			branch = "then"
		}
		if child, ok := schema[branch].(map[string]any); ok && !schemaAccepts(child, value) {
			return false
		}
	}
	return true
}
