package mcpserver

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

func TestRegistryRegistersEveryToolExactlyOnce(t *testing.T) {
	backend := &fakeBackend{t: t}
	server, session := newTestServer(t, backend, nil)
	defer func() {
		if got := backend.violationsSnapshot(); len(got) != 0 {
			t.Fatalf("port violations during server construction: %v", got)
		}
	}()
	if len(server.registry) != 75 {
		t.Fatalf("registry has %d tools, want 75", len(server.registry))
	}
	want := toolargs.Names(testLimits())
	if len(want) != 75 {
		t.Fatalf("toolargs registry has %d tools, want 75", len(want))
	}
	for _, name := range want {
		if _, ok := server.registry[name]; !ok {
			t.Fatalf("tool %q is missing from the MCP registry", name)
		}
	}
	if len(preservedRDP) != 45 {
		t.Fatalf("preserved RDP set has %d names, want 45", len(preservedRDP))
	}
	for name := range preservedRDP {
		if !strings.HasPrefix(string(name), "rdp_") {
			t.Fatalf("preserved capability %q is not an rdp_ tool", name)
		}
		if _, ok := server.registry[name]; !ok {
			t.Fatalf("preserved capability %q is not registered", name)
		}
	}
	if got := session; got == nil {
		t.Fatal("client session is nil")
	}
}

func TestToolsListAdvertisesFrozenInventory(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	result, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	if len(result.Tools) != 75 {
		t.Fatalf("tools/list returned %d tools, want 75", len(result.Tools))
	}
	inputs := loadJSONFixture(t, "testdata/contracts/input-schemas.json")
	outputs := loadJSONFixture(t, "testdata/contracts/output-schemas.json")
	seen := map[string]bool{}
	for _, tool := range result.Tools {
		if seen[tool.Name] {
			t.Fatalf("duplicate tool %q in tools/list", tool.Name)
		}
		seen[tool.Name] = true
		wantInput, ok := inputs[tool.Name]
		if !ok {
			t.Fatalf("tool %q is not part of the frozen inventory", tool.Name)
		}
		if diff := jsonDiff(wantInput, tool.InputSchema); diff != "" {
			t.Fatalf("tool %q input schema drifted: %s", tool.Name, diff)
		}
		descriptor, ok := backendRegistryEntry(t, tool.Name)
		if !ok {
			continue
		}
		wantOutput, ok := outputs[descriptor.output]
		if !ok {
			t.Fatalf("tool %q references unknown output schema %q", tool.Name, descriptor.output)
		}
		if diff := jsonDiff(wantOutput, tool.OutputSchema); diff != "" {
			t.Fatalf("tool %q output schema drifted: %s", tool.Name, diff)
		}
		if tool.Annotations == nil {
			t.Fatalf("tool %q has no annotations", tool.Name)
		}
		if tool.Annotations.DestructiveHint == nil || tool.Annotations.OpenWorldHint == nil {
			t.Fatalf("tool %q leaves a safety hint implicit", tool.Name)
		}
		if tool.Title == "" || tool.Description == "" {
			t.Fatalf("tool %q has no title or description", tool.Name)
		}
	}
	for name := range inputs {
		if !seen[name] {
			t.Fatalf("frozen tool %q is not advertised", name)
		}
	}
}

// backendRegistryEntry rebuilds the descriptor table for a name. The server
// keeps the same data; this keeps the schema assertions independent of handle
// internals that the protocol round trip already exercised.
func backendRegistryEntry(t *testing.T, name string) (descriptor, bool) {
	t.Helper()
	registry, err := buildRegistry(testLimits(), mustOutputSchemas(t))
	if err != nil {
		t.Fatalf("build registry: %v", err)
	}
	d, ok := registry[contract.ToolName(name)]
	return d, ok
}

func mustOutputSchemas(t *testing.T) map[string]any {
	t.Helper()
	schemas, err := loadOutputSchemas()
	if err != nil {
		t.Fatalf("load output schemas: %v", err)
	}
	return schemas
}

func TestEmbeddedOutputSchemasMatchFrozenFixture(t *testing.T) {
	embedded := mustOutputSchemas(t)
	fixture := loadJSONFixture(t, "testdata/contracts/output-schemas.json")
	if diff := jsonDiff(fixture, embedded); diff != "" {
		t.Fatalf("embedded output schemas drifted from the fixture: %s", diff)
	}
}

func TestAnnotationsAreTruthful(t *testing.T) {
	registry, err := buildRegistry(testLimits(), mustOutputSchemas(t))
	if err != nil {
		t.Fatalf("build registry: %v", err)
	}
	readOnly := map[contract.ToolName]bool{
		"targets_list": true, "ssh_connections": true, "ssh_job_status": true, "ssh_jobs": true,
		"ssh_upload_status": true, "rdp_connections": true, "rdp_operation_status": true,
		"rdp_operation_list": true, "rdp_output_status": true, "rdp_upload_status": true,
		"rdp_list_processes": true, "rdp_get_system_info": true, "rdp_scrape": true,
		"rdp_file_read": true, "rdp_file_list": true, "rdp_file_search": true,
		"rdp_file_download": true, "rdp_reg_read": true, "rdp_service_list": true,
		"rdp_task_list": true, "rdp_ping": true, "rdp_port_check": true,
		"rdp_net_connections": true, "rdp_event_log": true, "rdp_get_task_status": true,
		"rdp_get_running_tasks": true,
	}
	consuming := map[contract.ToolName]bool{
		"rdp_snapshot": true, "rdp_annotated_snapshot": true, "ssh_output_read": true,
		"rdp_output_read": true, "rdp_ocr": true, "rdp_screen_record": true,
		"rdp_get_clipboard": true,
	}
	for name, d := range registry {
		if d.annotations.DestructiveHint == nil || d.annotations.OpenWorldHint == nil {
			t.Fatalf("tool %q leaves a safety hint implicit", name)
		}
		wantReadOnly := readOnly[name]
		if consuming[name] && d.annotations.ReadOnlyHint {
			t.Fatalf("consuming tool %q claims to be read-only", name)
		}
		if d.annotations.ReadOnlyHint != wantReadOnly {
			t.Fatalf("tool %q read-only hint is %v, want %v", name, d.annotations.ReadOnlyHint, wantReadOnly)
		}
		if wantReadOnly && *d.annotations.DestructiveHint {
			t.Fatalf("read-only tool %q claims to be destructive", name)
		}
	}
	if registry["ssh_execute"].annotations.ReadOnlyHint {
		t.Fatal("ssh_execute claims to be read-only")
	}
	if !*registry["rdp_close"].annotations.DestructiveHint {
		t.Fatal("rdp_close does not declare its destructive effect")
	}
	if registry["rdp_snapshot"].annotations.ReadOnlyHint {
		t.Fatal("rdp_snapshot consumes screen state but claims to be read-only")
	}
}

// TestAdapterImportsStayInsideTheLease is requirement 1: no backend package
// may be imported by the adapter. stdlib, contract, toolargs and the SDK are
// the only allowed roots.
func TestAdapterImportsStayInsideTheLease(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob package files: %v", err)
	}
	allowedSallyport := map[string]bool{"internal/contract": true, "internal/toolargs": true}
	parsed := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed++
		syntax, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, spec := range syntax.Imports {
			path := strings.Trim(spec.Path.Value, `"`)
			switch {
			case strings.HasPrefix(path, "github.com/4q4r/sallyport/"):
				if !allowedSallyport[strings.TrimPrefix(path, "github.com/4q4r/sallyport/")] {
					t.Fatalf("%s imports forbidden package %q", file, path)
				}
			case path == "github.com/modelcontextprotocol/go-sdk/mcp":
			case strings.Contains(strings.Split(path, "/")[0], "."):
				t.Fatalf("%s imports unexpected third-party package %q", file, path)
			}
		}
	}
	if parsed == 0 {
		t.Fatal("no non-test package files were inspected")
	}
	for _, reserved := range []string{"transport", "http", "stdio", "envelope", "oauth"} {
		matches, err := filepath.Glob(reserved + "*.go")
		if err != nil {
			t.Fatalf("glob %s: %v", reserved, err)
		}
		if len(matches) != 0 {
			t.Fatalf("W10-reserved files exist in the W9 slice: %v", matches)
		}
	}
}

func TestBuildRegistryRejectsUnknownOutputSchema(t *testing.T) {
	if _, err := buildRegistry(testLimits(), map[string]any{"Unrelated": map[string]any{}}); err == nil {
		t.Fatal("registry accepted a descriptor with no matching output schema")
	}
}

func loadJSONFixture(t *testing.T, rel string) map[string]any {
	t.Helper()
	data, err := readFixture(rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	if len(value) == 0 {
		t.Fatalf("%s is empty", rel)
	}
	return value
}

// jsonDiff normalizes both sides through JSON so typed Go maps and decoded
// fixtures compare by content rather than by integer width.
func jsonDiff(want, got any) string {
	a, err := json.Marshal(want)
	if err != nil {
		return err.Error()
	}
	b, err := json.Marshal(got)
	if err != nil {
		return err.Error()
	}
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		return err.Error()
	}
	if err := json.Unmarshal(b, &y); err != nil {
		return err.Error()
	}
	if reflect.DeepEqual(x, y) {
		return ""
	}
	return "want " + truncateJSON(a) + " got " + truncateJSON(b)
}

func truncateJSON(data []byte) string {
	const limit = 400
	if len(data) <= limit {
		return string(data)
	}
	return string(data[:limit]) + "..."
}

func TestOutputSchemasCoverEveryDescriptor(t *testing.T) {
	schemas := mustOutputSchemas(t)
	registry, err := buildRegistry(testLimits(), schemas)
	if err != nil {
		t.Fatalf("build registry: %v", err)
	}
	used := map[string]bool{}
	for _, d := range registry {
		used[d.output] = true
		if schema, ok := schemas[d.output]; !ok {
			t.Fatalf("tool %q references missing output schema %q", d.name, d.output)
		} else if object, _ := schema.(map[string]any); object["type"] != "object" {
			t.Fatalf("output schema %q is not a bounded object schema", d.output)
		} else if object["additionalProperties"] != false {
			t.Fatalf("output schema %q accepts unbounded extra properties", d.output)
		}
	}
	if len(used) < 15 {
		t.Fatalf("only %d distinct output schemas are referenced", len(used))
	}
	if len(schemas) != 26 {
		t.Fatalf("output schema fixture has %d entries, want 26", len(schemas))
	}
	for name, raw := range schemas {
		object, ok := raw.(map[string]any)
		if !ok || object["type"] != "object" || object["additionalProperties"] != false {
			t.Fatalf("output schema %q is not a closed object schema", name)
		}
	}
}

func TestNoBackendFilesOutsideLease(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package directory: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	allowed := map[string]bool{
		"ports.go": true, "registry.go": true, "server.go": true, "dispatch.go": true,
		"results.go": true, "receipts.go": true, "progress.go": true, "output-schemas.json": true,
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".json") {
			continue
		}
		if !allowed[name] {
			t.Fatalf("unexpected production file %q in the W9 slice", name)
		}
	}
}
