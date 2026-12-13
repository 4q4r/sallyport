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

// TestAll45InputContracts proves the preserved 45 RDP capability contracts are
// published as closed bounded objects and that unknown, nested and malformed
// arguments are rejected before any endpoint exists.
func TestAll45InputContracts(t *testing.T) {
	dir := testDir(t, "all45")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	tools := listTools(t, ctx, session.session)

	// The lifecycle additions are exactly the tools that are not legacy
	// capabilities; everything else is the preserved 45-tool inventory.
	lifecycle := map[string]bool{
		"rdp_connect": true, "rdp_close": true,
		"rdp_connections": true, "rdp_operation_list": true, "rdp_operation_status": true,
		"rdp_operation_cancel": true, "rdp_output_read": true, "rdp_output_status": true,
		"rdp_upload_begin": true, "rdp_upload_chunk": true, "rdp_upload_commit": true,
		"rdp_upload_abort": true, "rdp_upload_status": true, "rdp_local_target_open": true,
	}
	capabilities := 0
	for _, tool := range tools {
		if !strings.HasPrefix(tool.Name, "rdp_") || lifecycle[tool.Name] {
			continue
		}
		capabilities++
		assertClosedObjectSchema(t, tool)
	}
	if capabilities != 45 {
		t.Fatalf("published RDP capability contracts = %d, want the preserved 45", capabilities)
	}

	// A representative sample across families rejects unknown and nested
	// fields with invalid_argument before any endpoint or effect exists.
	cases := []struct {
		name string
		args map[string]any
	}{
		{"rdp_snapshot", map[string]any{"nested": map[string]any{"a": 1}}},
		{"rdp_click", map[string]any{"x": 1, "y": 2, "unknown_field": 3}},
		{"rdp_file_upload", map[string]any{"path": "C:\\x", "unknown_field": true}},
		{"rdp_wait", map[string]any{"timeout_seconds": 1, "options": map[string]any{"ms": 1}}},
		{"rdp_operation_status", map[string]any{"operation_id": "0123456789abcdef0123456789abcdef", "extra": 1}},
	}
	for _, testCase := range cases {
		result := callTool(t, ctx, session.session, testCase.name, testCase.args)
		if !result.IsError {
			t.Fatalf("%s accepted an undeclared field", testCase.name)
		}
		if code, _ := faultOf(t, result); code != "invalid_argument" {
			t.Fatalf("%s undeclared field fault = %q, want invalid_argument", testCase.name, code)
		}
	}

	// Required-field and type errors are argument errors, not backend errors.
	invalid := []struct {
		name string
		args map[string]any
	}{
		{"rdp_click", map[string]any{"x": 1}},
		{"rdp_click", map[string]any{"x": "one", "y": 2}},
		{"rdp_file_upload", map[string]any{"path": "C:\\x"}},
		{"rdp_wait", map[string]any{"timeout_seconds": 0}},
		{"rdp_snapshot", map[string]any{"max_width": -1}},
		{"rdp_file_read", map[string]any{"path": "C:\\x", "offset": -1}},
		{"rdp_operation_status", map[string]any{"operation_id": "not-a-handle"}},
	}
	for _, testCase := range invalid {
		result := callTool(t, ctx, session.session, testCase.name, testCase.args)
		if !result.IsError {
			t.Fatalf("%s accepted invalid arguments %v", testCase.name, testCase.args)
		}
		if code, _ := faultOf(t, result); code != "invalid_argument" {
			t.Fatalf("%s invalid-argument fault = %q", testCase.name, code)
		}
	}
}

// TestSSHExecutionOptionsSchemaAndRuntime proves the SSH execution option
// contract: the schema carries the documented defaults and 600-second cap, and
// invalid combinations are rejected as arguments while valid options reach the
// connection lookup.
func TestSSHExecutionOptionsSchemaAndRuntime(t *testing.T) {
	dir := testDir(t, "ssh-options")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	tools := listTools(t, ctx, session.session)
	execute := findTool(t, tools, "ssh_execute")
	encoded, _ := json.Marshal(execute.InputSchema)
	schema := string(encoded)
	for _, want := range []string{`"timeout_seconds"`, `"maximum":600`, `"pty_cols"`, `"pty_rows"`, `"use_login_shell"`, `"enable_pty"`, `"command"`, `"upload_id"`} {
		if !strings.Contains(schema, want) {
			t.Fatalf("ssh_execute schema misses %s: %s", want, schema)
		}
	}

	// Options are schema-checked before a connection is resolved.
	badOptions := []map[string]any{
		{"connection_id": "0123456789abcdef0123456789abcdef", "command": "true", "timeout_seconds": 0},
		{"connection_id": "0123456789abcdef0123456789abcdef", "command": "true", "timeout_seconds": 601},
		{"connection_id": "0123456789abcdef0123456789abcdef", "command": "true", "pty_cols": -1},
		{"connection_id": "0123456789abcdef0123456789abcdef", "command": "true", "pty_rows": -1},
		{"connection_id": "0123456789abcdef0123456789abcdef"},
		{"connection_id": "0123456789abcdef0123456789abcdef", "command": "true", "upload_id": "0123456789abcdef0123456789abcdef"},
	}
	for _, args := range badOptions {
		result := callTool(t, ctx, session.session, "ssh_execute", args)
		if !result.IsError {
			t.Fatalf("ssh_execute accepted %v", args)
		}
		if code, _ := faultOf(t, result); code != "invalid_argument" {
			t.Fatalf("ssh_execute option fault = %q for %v", code, args)
		}
	}

	// Valid options pass argument decoding and fail only at the connection
	// lookup; the connection does not exist in this process.
	result := callTool(t, ctx, session.session, "ssh_execute", map[string]any{
		"connection_id":   "0123456789abcdef0123456789abcdef",
		"command":         "true",
		"timeout_seconds": 600,
		"use_login_shell": true,
		"enable_pty":      true,
		"pty_cols":        120,
		"pty_rows":        40,
	})
	if !result.IsError {
		t.Fatal("ssh_execute on an absent connection returned success")
	}
	if code, _ := faultOf(t, result); code != "not_found" {
		t.Fatalf("absent connection fault = %q, want not_found", code)
	}
}

// TestClickExactlyOneCompleteTarget and TestUploadExactlyOneSource cover the
// exclusive-selector families through the published schema and real decoding.
func TestClickExactlyOneCompleteTarget(t *testing.T) {
	dir := testDir(t, "click-selector")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	tools := listTools(t, ctx, session.session)
	schema, _ := json.Marshal(findTool(t, tools, "rdp_click").InputSchema)
	if !strings.Contains(string(schema), `"oneOf"`) {
		t.Fatalf("rdp_click schema has no selector exclusivity: %s", schema)
	}
	cases := []map[string]any{
		{"x": 1, "y": 2, "element": 3},
		{"x": 1},
		{"element": 3, "y": 2},
		{"connection_id": "0123456789abcdef0123456789abcdef", "local_target_ref": "fedcba9876543210fedcba9876543210", "x": 1, "y": 2},
		{"x": 1, "y": 2, "action": "triple"},
		{"x": 1, "y": 2, "button": "side"},
	}
	for _, args := range cases {
		result := callTool(t, ctx, session.session, "rdp_click", args)
		if !result.IsError {
			t.Fatalf("rdp_click accepted %v", args)
		}
		if code, _ := faultOf(t, result); code != "invalid_argument" {
			t.Fatalf("rdp_click fault = %q for %v", code, args)
		}
	}
}

func TestUploadExactlyOneSource(t *testing.T) {
	dir := testDir(t, "upload-source")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	cases := []map[string]any{
		{"connection_id": "0123456789abcdef0123456789abcdef", "path": "C:\\x"},
		{"connection_id": "0123456789abcdef0123456789abcdef", "path": "C:\\x", "data_base64": "", "local_path": "/tmp/x"},
		{"connection_id": "0123456789abcdef0123456789abcdef", "path": "C:\\x", "data_base64": "a"},
	}
	for _, args := range cases {
		result := callTool(t, ctx, session.session, "rdp_file_upload", args)
		if !result.IsError {
			t.Fatalf("rdp_file_upload accepted %v", args)
		}
		if code, _ := faultOf(t, result); code != "invalid_argument" {
			t.Fatalf("rdp_file_upload fault = %q for %v", code, args)
		}
	}
}

func listTools(t *testing.T, ctx context.Context, session *mcp.ClientSession) []*mcp.Tool {
	t.Helper()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	return tools.Tools
}

func assertClosedObjectSchema(t *testing.T, tool *mcp.Tool) {
	t.Helper()
	encoded, _ := json.Marshal(tool.InputSchema)
	var schema map[string]any
	if err := json.Unmarshal(encoded, &schema); err != nil {
		t.Fatalf("tool %q input schema is not JSON: %v", tool.Name, err)
	}
	if schema["type"] != "object" || schema["additionalProperties"] != false {
		t.Fatalf("tool %q input schema is not a closed object: %s", tool.Name, encoded)
	}
	if _, ok := schema["properties"].(map[string]any); !ok {
		t.Fatalf("tool %q input schema has no properties: %s", tool.Name, encoded)
	}
}
