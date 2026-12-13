//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestOutputSchemaSuccessAndErrorSeparation proves every published tool carries
// an output schema, a successful call validates against the declared shape and
// a failed call carries only the typed fault, never fabricated success fields.
func TestOutputSchemaSuccessAndErrorSeparation(t *testing.T) {
	dir := testDir(t, "schema-separation")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)

	tools, err := session.session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if len(tools.Tools) == 0 {
		t.Fatal("tools/list returned no tools")
	}
	for _, tool := range tools.Tools {
		if tool.OutputSchema == nil {
			t.Fatalf("tool %q publishes no output schema", tool.Name)
		}
		var schema map[string]any
		encoded, _ := json.Marshal(tool.OutputSchema)
		if err := json.Unmarshal(encoded, &schema); err != nil || schema["type"] != "object" {
			t.Fatalf("tool %q output schema is not a bounded object: %s", tool.Name, encoded)
		}
		if schema["additionalProperties"] != false {
			t.Fatalf("tool %q output schema permits undeclared properties", tool.Name)
		}
	}

	// A successful call returns structured content matching its declared shape.
	success := callTool(t, ctx, session.session, "targets_list", map[string]any{})
	if success.IsError {
		t.Fatalf("targets_list failed: %s", resultText(success))
	}
	page := successMap(t, success)
	items, ok := page["items"].([]any)
	if !ok {
		t.Fatalf("targets_list items = %T, want an array", page["items"])
	}
	if len(items) != 1 {
		t.Fatalf("targets_list returned %d items, want the local profile", len(items))
	}
	entry, _ := items[0].(map[string]any)
	if mapString(entry, "id") != "localdesk" || mapString(entry, "mode") != "local" || mapString(entry, "protocol") != "rdp" {
		t.Fatalf("targets_list entry = %v", entry)
	}
	if _, ok := page["next_cursor"].(string); !ok {
		t.Fatalf("targets_list next_cursor = %T, want string", page["next_cursor"])
	}

	// A failed call returns the typed fault without success fields.
	failure := callTool(t, ctx, session.session, "rdp_local_target_open", map[string]any{"target_id": "absent"})
	if !failure.IsError {
		t.Fatal("an unknown local target returned success")
	}
	if failure.StructuredContent != nil {
		t.Fatalf("a failed call carried structured success content: %v", failure.StructuredContent)
	}
	var fault map[string]any
	if err := json.Unmarshal([]byte(resultText(failure)), &fault); err != nil {
		t.Fatalf("decoding the fault: %v", err)
	}
	if code := mapString(fault, "code"); code != "not_found" {
		t.Fatalf("unknown target fault = %q, want not_found (a zero-effect access decision must not be reported as outcome_unknown; routed to W7)", code)
	}
	for _, successKey := range []string{"ref", "binding", "capabilities"} {
		if _, present := fault[successKey]; present {
			t.Fatalf("a failed call carries the success field %q", successKey)
		}
	}
}

// TestTitlesAndBehaviorHints proves every preserved tool publishes a title and
// a coherent hint set: read-only tools are non-destructive, and the documented
// mutating families are never advertised as read-only.
func TestTitlesAndBehaviorHints(t *testing.T) {
	dir := testDir(t, "titles-hints")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	tools, err := session.session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	byName := map[string]bool{}
	readOnly := []string{"targets_list", "ssh_connections", "ssh_jobs", "ssh_job_status", "rdp_connections", "rdp_operation_list", "rdp_operation_status", "rdp_output_status"}
	mutating := []string{"ssh_connect", "ssh_execute", "ssh_close", "ssh_upload_begin", "ssh_upload_chunk", "ssh_upload_commit", "rdp_click", "rdp_type", "rdp_file_write", "rdp_file_upload", "rdp_upload_begin", "rdp_upload_chunk", "rdp_upload_commit", "rdp_local_target_open"}
	for _, tool := range tools.Tools {
		byName[tool.Name] = true
		if tool.Annotations == nil || strings.TrimSpace(tool.Annotations.Title) == "" {
			t.Fatalf("tool %q publishes no title", tool.Name)
		}
		if tool.Description == "" {
			t.Fatalf("tool %q publishes no description", tool.Name)
		}
	}
	for _, name := range readOnly {
		tool := findTool(t, tools.Tools, name)
		annotation := tool.Annotations
		if !annotation.ReadOnlyHint {
			t.Fatalf("read-only tool %q is not marked readOnly", name)
		}
		if annotation.DestructiveHint != nil && *annotation.DestructiveHint {
			t.Fatalf("read-only tool %q is marked destructive", name)
		}
	}
	for _, name := range mutating {
		tool := findTool(t, tools.Tools, name)
		annotation := tool.Annotations
		if annotation.ReadOnlyHint {
			t.Fatalf("mutating tool %q is advertised read-only", name)
		}
	}
	if !byName["targets_list"] || !byName["ssh_execute"] {
		t.Fatalf("the tool catalogue misses core tools: %v", byName)
	}
}

func findTool(t *testing.T, tools []*mcp.Tool, name string) *mcp.Tool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %q is not published", name)
	return nil
}
