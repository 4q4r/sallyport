package mcpserver

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

func TestEveryValidWireCaseIsAccepted(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	valid, _ := loadWireCases(t)
	seen := map[string]bool{}
	rdpNames := map[string]bool{}
	for _, tc := range valid {
		t.Run(tc.Tool, func(t *testing.T) {
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      tc.Tool,
				Arguments: tc.Arguments,
			})
			if err != nil {
				t.Fatalf("call %s: %v", tc.Tool, err)
			}
			if result.IsError {
				t.Fatalf("%s rejected valid arguments: %s", tc.Tool, contentText(result))
			}
			if result.StructuredContent == nil {
				t.Fatalf("%s returned no structured content", tc.Tool)
			}
			if len(result.Content) == 0 {
				t.Fatalf("%s returned no text content", tc.Tool)
			}
			text, ok := result.Content[0].(*mcp.TextContent)
			if !ok {
				t.Fatalf("%s first content item is %T, want text", tc.Tool, result.Content[0])
			}
			if !json.Valid([]byte(text.Text)) {
				t.Fatalf("%s duplicated text is not JSON: %s", tc.Tool, text.Text)
			}
		})
		seen[tc.Tool] = true
		if _, ok := preservedRDP[contract.ToolName(tc.Tool)]; ok {
			rdpNames[tc.Tool] = true
		}
	}
	for _, name := range toolargs.Names(testLimits()) {
		if !seen[string(name)] {
			t.Fatalf("tool %q has no valid wire case", name)
		}
	}
	for name := range preservedRDP {
		if !rdpNames[string(name)] {
			t.Fatalf("preserved capability %q has no valid wire case", name)
		}
	}
	if len(rdpNames) != len(preservedRDP) {
		t.Fatalf("valid cases cover %d preserved capabilities, want %d", len(rdpNames), len(preservedRDP))
	}
	if len(seen) != 75 {
		t.Fatalf("valid cases cover %d tools, want 75", len(seen))
	}
	if got := backend.violationsSnapshot(); len(got) != 0 {
		t.Fatalf("port violations: %v", got)
	}
}

func TestEveryInvalidWireCaseIsRejected(t *testing.T) {
	backend := &fakeBackend{t: t}
	server, session := newTestServer(t, backend, nil)
	_, invalid := loadWireCases(t)
	covered := map[string]bool{}
	for _, tc := range invalid {
		t.Run(tc.Tool+"/"+tc.Reason, func(t *testing.T) {
			if tc.Tool == "missing_tool" {
				if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{
					Name:      tc.Tool,
					Arguments: tc.Raw,
				}); err == nil {
					t.Fatal("unknown tool name was accepted by the protocol layer")
				}
				return
			}
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      tc.Tool,
				Arguments: tc.Raw,
			})
			if err != nil {
				t.Fatalf("call %s returned a protocol error instead of an isError result: %v", tc.Tool, err)
			}
			if !result.IsError {
				t.Fatalf("%s accepted invalid arguments (%s)", tc.Tool, tc.Reason)
			}
			if result.StructuredContent != nil {
				t.Fatalf("%s invalid result carries structured success content", tc.Tool)
			}
			fault := decodeFaultText(t, result)
			if fault.Code != "invalid_argument" {
				t.Fatalf("%s fault code is %q, want invalid_argument", tc.Tool, fault.Code)
			}
			payload, err := server.measureResult(result)
			if err != nil {
				t.Fatalf("%s fault is unmeasurable: %v", tc.Tool, err)
			}
			if !fitsResponse(payload, server.limits.Output.MaxResponseBytes) {
				t.Fatalf("%s fault exceeded the response budget: %d bytes", tc.Tool, payload)
			}
		})
		covered[tc.Tool] = true
	}
	if !covered["ssh_execute"] || !covered["rdp_snapshot"] {
		t.Fatalf("invalid cases do not cover both dispatch paths: %v", covered)
	}
}

func TestUnknownToolIsAProtocolError(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "definitely_not_a_tool", Arguments: map[string]any{}}); err == nil {
		t.Fatal("unknown tool call succeeded")
	}
}

func TestDispatchPassesTheConfiguredOwner(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"targets_list", map[string]any{}},
		{"ssh_connections", map[string]any{}},
		{"rdp_connections", map[string]any{}},
	} {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: call.name, Arguments: call.args})
		if err != nil {
			t.Fatalf("call %s: %v", call.name, err)
		}
		if result.IsError {
			t.Fatalf("%s failed: %s", call.name, contentText(result))
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.owners) == 0 {
		t.Fatal("no owner reached a port")
	}
	for _, owner := range backend.owners {
		if owner.Principal != testPrincipal || owner.ServerGeneration != testGeneration {
			t.Fatalf("port received owner %#v, want the configured local identity", owner)
		}
	}
}

func TestDispatchUsesTheTypedRDPFacade(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_click",
		Arguments: map[string]any{"connection_id": testHandle, "x": 10, "y": 20},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if result.IsError {
		t.Fatalf("rdp_click failed: %s", contentText(result))
	}
	found := false
	backend.mu.Lock()
	for _, effect := range backend.effects {
		found = found || effect == "rdp_invoke"
	}
	backend.mu.Unlock()
	if !found {
		t.Fatalf("rdp_click did not route through the typed facade: %v", backend.effects)
	}
}

func TestImageToolsReturnOrderedImageContent(t *testing.T) {
	// The protocol round trip decodes images into typed content; the DTO order
	// is asserted in the results test. Here the shape is verified end to end.
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_snapshot",
		Arguments: map[string]any{"connection_id": testHandle},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if result.IsError {
		t.Fatalf("rdp_snapshot failed: %s", contentText(result))
	}
	structured, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured content is %T, want a JSON object", result.StructuredContent)
	}
	if _, ok := structured["inline"]; !ok {
		t.Fatalf("RDP reply lost its inline block: %#v", structured)
	}
	var image *mcp.ImageContent
	for _, item := range result.Content {
		if candidate, ok := item.(*mcp.ImageContent); ok {
			image = candidate
		}
	}
	if image == nil {
		t.Fatalf("rdp_snapshot returned no typed image content: %#v", result.Content)
	}
	if image.MIMEType != "image/png" {
		t.Fatalf("image MIME is %q, want image/png", image.MIMEType)
	}
	if got, want := string(image.Data), "png-bytes"; got != want {
		t.Fatalf("image data crossed the wire as %q, want raw %q", got, want)
	}
}

func TestOutputReadsBindToTheJobStream(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "ssh_output_read",
		Arguments: map[string]any{"job_id": testHandle, "stream": "stderr", "cursor": "c1"},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !result.IsError {
		t.Fatalf("a stream the job never produced was readable: %#v", result.Content)
	}
	if code := decodeFaultText(t, result).Code; code != "invalid_argument" {
		t.Fatalf("fault code is %q, want invalid_argument", code)
	}
	// The fake offers only stdout; the rejected request must not have reached
	// the spool at all.
	backend.mu.Lock()
	defer backend.mu.Unlock()
	for _, effect := range backend.effects {
		if effect == "results_read" {
			t.Fatal("a rejected stream still consumed an output page")
		}
	}
}

func TestPreservedSetIsExact(t *testing.T) {
	registry, err := buildRegistry(testLimits(), mustOutputSchemas(t))
	if err != nil {
		t.Fatalf("build registry: %v", err)
	}
	var lifecycle []contract.ToolName
	for name := range registry {
		if _, ok := preservedRDP[name]; !ok {
			lifecycle = append(lifecycle, name)
		}
	}
	slices.Sort(lifecycle)
	if len(lifecycle) != 30 {
		t.Fatalf("lifecycle tool count is %d, want 30: %v", len(lifecycle), lifecycle)
	}
}

func TestDecodeFaultKeepsOnlySalientField(t *testing.T) {
	fault := decodeFault(argumentError{})
	if fault.Code != "invalid_argument" {
		t.Fatalf("decode fault code is %q", fault.Code)
	}
	if fault.Field != "page_bytes" {
		t.Fatalf("decode fault field is %q, want page_bytes", fault.Field)
	}
	if fault.Message != "" {
		t.Fatalf("decode fault leaked a producer message: %q", fault.Message)
	}
	if got := decodeFault(argumentError2{}); got.Field != "" {
		t.Fatalf("a sentence was accepted as a field name: %q", got.Field)
	}
}

type argumentError2 struct{}

func (argumentError2) Error() string { return "totally unsupported input" }

type argumentError struct{}

func (argumentError) Error() string { return "page_bytes: integer outside allowed range" }

func contentText(result *mcp.CallToolResult) string {
	if len(result.Content) == 0 {
		return "<no content>"
	}
	if text, ok := result.Content[0].(*mcp.TextContent); ok {
		return text.Text
	}
	return "<non-text content>"
}

// TestEveryPreservedCapabilityRejectsUnknownProperties proves strict argument
// validation for all 45 preserved names, not just the representative invalid
// fixtures: each valid base case gains one unknown property and must fail
// before any backend effect.
func TestEveryPreservedCapabilityRejectsUnknownProperties(t *testing.T) {
	backend := &fakeBackend{t: t}
	_, session := newTestServer(t, backend, nil)
	valid, _ := loadWireCases(t)
	base := map[string]json.RawMessage{}
	for _, tc := range valid {
		base[tc.Tool] = tc.Arguments
	}
	for name := range preservedRDP {
		raw, ok := base[string(name)]
		if !ok {
			t.Fatalf("preserved capability %q has no valid base case", name)
		}
		var args map[string]any
		if err := json.Unmarshal(raw, &args); err != nil {
			t.Fatalf("%s: decode base arguments: %v", name, err)
		}
		args["unexpected_property"] = true
		mutated, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("%s: encode arguments: %v", name, err)
		}
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      string(name),
			Arguments: json.RawMessage(mutated),
		})
		if err != nil {
			t.Fatalf("%s: call: %v", name, err)
		}
		if !result.IsError {
			t.Fatalf("%s accepted an unknown property", name)
		}
		if code := decodeFaultText(t, result).Code; code != "invalid_argument" {
			t.Fatalf("%s fault code is %q, want invalid_argument", name, code)
		}
	}
	if got := backend.effectCount(); got != 0 {
		t.Fatalf("%d effects ran for rejected arguments", got)
	}
}
