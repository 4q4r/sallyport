package mcpserver

import (
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
)

// TestShippedDefaultsServeCallsThroughStdio proves the documented no-override
// configuration actually serves MCP calls through the real stdio adapter. The
// adapter emits every outbound payload twice (structured content and
// duplicated JSON text), so a page-reading call reserves two encoded copies of
// the default 1 MiB page; the shipped 3 MiB response budget must admit it.
// With the old 2 MiB budget both calls were rejected as response_budget before
// dispatch.
func TestShippedDefaultsServeCallsThroughStdio(t *testing.T) {
	snap, err := config.Load("../../testdata/config/minimal.toml")
	if err != nil {
		t.Fatalf("load shipped defaults: %v", err)
	}
	limits := snap.Limits()
	if limits.Output.MaxResponseBytes != 3_145_728 ||
		limits.Output.PageBytesDefault != 1_048_576 ||
		limits.Output.PageBytesMax != 1_048_576 {
		t.Fatalf("minimal.toml output limits = %+v, want the shipped 3 MiB budget and 1 MiB pages", limits.Output)
	}
	mode, err := snap.ModeOptions(contract.ProcessMode("serve"), contract.Transport("stdio"))
	if err != nil {
		t.Fatalf("stdio mode options: %v", err)
	}
	options := testOptions()
	options.Limits = limits
	backend := &fakeBackend{t: t}
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new stdio server: %v", err)
	}
	harness := startStdioHarness(t, server, backend, mode.StdioMaxRequestBytes)
	harness.initialize(t)

	harness.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"targets_list","arguments":{}}}`)
	listLine := harness.stdout.waitForResponseID(t, "1")
	if !strings.Contains(listLine, `"result"`) || strings.Contains(listLine, "response_budget") || strings.Contains(listLine, `"isError":true`) {
		t.Fatalf("targets_list response was not a result: %s", listLine)
	}

	// page_bytes is omitted: the call uses the default page size and the
	// adapter's default-page admission reserve.
	harness.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rdp_output_read","arguments":{"result_ref":"`+testHandle+`","cursor":"c1"}}}`)
	pageLine := harness.stdout.waitForResponseID(t, "2")
	if !strings.Contains(pageLine, `"result"`) || strings.Contains(pageLine, "response_budget") || strings.Contains(pageLine, `"isError":true`) {
		t.Fatalf("rdp_output_read response was not a result: %s", pageLine)
	}
	if got := backend.effectCount(); got != 2 {
		t.Fatalf("dispatched effects = %d, want 2 (targets_list and results_read)", got)
	}
}
