package rdp

import (
	"context"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/4q4r/sallyport/internal/contract"
)

// if1Capabilities is the 45-name RDP surface from the IF-1 table. The backend
// must route every one of them and no more: a name here without a handler is a
// dead capability, and a handler without a name is an unreachable path.
var if1Capabilities = []contract.ToolName{
	"rdp_snapshot", "rdp_annotated_snapshot", "rdp_click", "rdp_type",
	"rdp_scroll", "rdp_move", "rdp_shortcut", "rdp_wait", "rdp_focus_window",
	"rdp_minimize_all", "rdp_app", "rdp_shell", "rdp_get_clipboard",
	"rdp_set_clipboard", "rdp_list_processes", "rdp_kill_process",
	"rdp_get_system_info", "rdp_reconnect_session", "rdp_notification",
	"rdp_play_sound", "rdp_lock_screen", "rdp_scrape", "rdp_file_read",
	"rdp_file_write", "rdp_file_list", "rdp_file_search", "rdp_file_download",
	"rdp_file_upload", "rdp_reg_read", "rdp_reg_write", "rdp_service_list",
	"rdp_service_start", "rdp_service_stop", "rdp_task_list", "rdp_task_create",
	"rdp_task_delete", "rdp_ping", "rdp_port_check", "rdp_net_connections",
	"rdp_event_log", "rdp_ocr", "rdp_screen_record", "rdp_cancel_task",
	"rdp_get_task_status", "rdp_get_running_tasks",
}

// sourceTasks are routed by the Service against its scoped task registries;
// they never reach a desktop handler.
var sourceTasks = map[string]bool{
	"CancelTask": true, "GetTaskStatus": true, "GetRunningTasks": true,
}

func TestEveryIF1CapabilityHasOneSourceHandler(t *testing.T) {
	if len(if1Capabilities) != 45 {
		t.Fatalf("IF-1 capability list has %d names, want 45", len(if1Capabilities))
	}
	if len(contractToSource) != len(if1Capabilities) {
		t.Fatalf("contractToSource has %d entries, want %d", len(contractToSource), len(if1Capabilities))
	}

	seenSource := map[string]contract.ToolName{}
	for _, name := range if1Capabilities {
		source, ok := contractToSource[name]
		if !ok {
			t.Errorf("%s has no source handler mapping", name)
			continue
		}
		if previous, dup := seenSource[source]; dup {
			t.Errorf("%s and %s both map to source %q", previous, name, source)
		}
		seenSource[source] = name
		if _, ok := handlers[source]; ok {
			continue
		}
		if _, ok := envHandlers[source]; ok {
			continue
		}
		if sourceTasks[source] {
			continue
		}
		t.Errorf("%s maps to %q, which has no handler", name, source)
	}
	for source, name := range sourceToContract {
		if contractToSource[name] != source {
			t.Errorf("sourceToContract[%q] = %q, which does not map back", source, name)
		}
	}
}

// Every executable source name is exactly one tier member, so an operator
// selection can neither strand a handler nor enable a phantom.
func TestEverySourceHandlerIsInOneTier(t *testing.T) {
	for _, source := range sourceToolNames() {
		if !allTools[source] {
			t.Errorf("handler %q is in no tier", source)
		}
	}
	for name := range allTools {
		if _, ok := handlers[name]; ok {
			continue
		}
		if _, ok := envHandlers[name]; ok {
			continue
		}
		if sourceTasks[name] {
			continue
		}
		t.Errorf("tier member %q has no handler", name)
	}
}

func TestTierNamesAreUniqueAcrossGroups(t *testing.T) {
	seen := map[string]int{}
	for i, group := range [][]string{tier1, tier2, tier3} {
		for _, name := range group {
			if previous, dup := seen[name]; dup {
				t.Errorf("%q appears in tier %d and tier %d", name, previous+1, i+1)
			}
			seen[name] = i
		}
	}
	for name := range seen {
		if _, ok := handlers[name]; ok {
			continue
		}
		if _, ok := envHandlers[name]; ok {
			continue
		}
		if sourceTasks[name] {
			continue
		}
		t.Errorf("tier member %q has no handler", name)
	}
}

// Every tool is assigned a concurrency category, either explicitly or by
// falling back to the concurrent query pool. The desktop tools are the ones
// that matter: two of those at once fight over one mouse.
func TestDesktopToolsAreSerialised(t *testing.T) {
	if categoryLimits[catDesktop] != 1 {
		t.Fatalf("desktop limit = %d, want 1", categoryLimits[catDesktop])
	}
	for _, name := range []string{"Click", "Type", "Snapshot", "ScreenRecord", "Shortcut"} {
		if got := categoryFor(name); got != catDesktop {
			t.Errorf("%s category = %s, want %s", name, got, catDesktop)
		}
	}
}

func TestSourceNamesAreSorted(t *testing.T) {
	names := sourceToolNames()
	if !slices.IsSorted(names) {
		t.Fatalf("sourceToolNames is not sorted: %v", names)
	}
}

type routeClass int

const (
	routeControllerDesktop routeClass = iota
	routeAgentOrLocal
	routeServiceTask
)

// if1Routes is the explicit route classification from the IF-1 table. It is
// written out per capability instead of derived from the maps under test, so a
// capability silently moving between controller, agent and service routing is
// a test failure rather than a tautology.
var if1Routes = map[contract.ToolName]routeClass{
	"rdp_snapshot":           routeControllerDesktop,
	"rdp_click":              routeControllerDesktop,
	"rdp_type":               routeControllerDesktop,
	"rdp_scroll":             routeControllerDesktop,
	"rdp_move":               routeControllerDesktop,
	"rdp_shortcut":           routeControllerDesktop,
	"rdp_wait":               routeControllerDesktop,
	"rdp_reconnect_session":  routeControllerDesktop,
	"rdp_annotated_snapshot": routeAgentOrLocal,
	"rdp_focus_window":       routeAgentOrLocal,
	"rdp_minimize_all":       routeAgentOrLocal,
	"rdp_app":                routeAgentOrLocal,
	"rdp_shell":              routeAgentOrLocal,
	"rdp_get_clipboard":      routeAgentOrLocal,
	"rdp_set_clipboard":      routeAgentOrLocal,
	"rdp_list_processes":     routeAgentOrLocal,
	"rdp_kill_process":       routeAgentOrLocal,
	"rdp_get_system_info":    routeAgentOrLocal,
	"rdp_notification":       routeAgentOrLocal,
	"rdp_play_sound":         routeAgentOrLocal,
	"rdp_lock_screen":        routeAgentOrLocal,
	"rdp_scrape":             routeAgentOrLocal,
	"rdp_file_read":          routeAgentOrLocal,
	"rdp_file_write":         routeAgentOrLocal,
	"rdp_file_list":          routeAgentOrLocal,
	"rdp_file_search":        routeAgentOrLocal,
	"rdp_file_download":      routeAgentOrLocal,
	"rdp_file_upload":        routeAgentOrLocal,
	"rdp_reg_read":           routeAgentOrLocal,
	"rdp_reg_write":          routeAgentOrLocal,
	"rdp_service_list":       routeAgentOrLocal,
	"rdp_service_start":      routeAgentOrLocal,
	"rdp_service_stop":       routeAgentOrLocal,
	"rdp_task_list":          routeAgentOrLocal,
	"rdp_task_create":        routeAgentOrLocal,
	"rdp_task_delete":        routeAgentOrLocal,
	"rdp_ping":               routeAgentOrLocal,
	"rdp_port_check":         routeAgentOrLocal,
	"rdp_net_connections":    routeAgentOrLocal,
	"rdp_event_log":          routeAgentOrLocal,
	"rdp_ocr":                routeAgentOrLocal,
	"rdp_screen_record":      routeAgentOrLocal,
	"rdp_cancel_task":        routeServiceTask,
	"rdp_get_task_status":    routeServiceTask,
	"rdp_get_running_tasks":  routeServiceTask,
}

func TestEveryIF1CapabilityKeepsItsRouteClass(t *testing.T) {
	if len(if1Routes) != len(if1Capabilities) {
		t.Fatalf("route table has %d entries, want %d", len(if1Routes), len(if1Capabilities))
	}
	for _, name := range if1Capabilities {
		want, ok := if1Routes[name]
		if !ok {
			t.Fatalf("%s has no route expectation", name)
		}
		source := contractToSource[name]
		var got routeClass
		switch {
		case sourceTasks[source]:
			got = routeServiceTask
		case desktopTools[source]:
			got = routeControllerDesktop
		case handlers[source] != nil:
			got = routeAgentOrLocal
		default:
			if _, ok := envHandlers[source]; !ok {
				t.Fatalf("%s maps to unexecutable source %q", name, source)
			}
			got = routeAgentOrLocal
		}
		if got != want {
			t.Errorf("%s routes as %v, want %v", name, got, want)
		}
	}
	// AnnotatedSnapshot must stay agent-side: the controller cannot annotate a
	// framebuffer without the in-session element map.
	if desktopTools[contractToSource["rdp_annotated_snapshot"]] {
		t.Fatal("rdp_annotated_snapshot was routed to the controller desktop")
	}
}

// A real handler result must reach the reply with a non-empty MIME. A
// hand-built block that already carries text/plain cannot catch a producer that
// forgets it, which is the defect this test now guards.
func TestReplyPreservesBlockOrderAndMIME(t *testing.T) {
	text, err := waitTool(context.Background(), arguments{"seconds": 0.001})
	if err != nil {
		t.Fatal(err)
	}
	text = text.withTaskID("task-1")
	reply, err := (&Service{}).replyFor(text, contract.TaskInfo{ID: "task-1"})
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	if reply.Task == nil || reply.Task.ID != "task-1" {
		t.Fatalf("reply task = %+v", reply.Task)
	}
	if len(reply.Inline) != 1 {
		t.Fatalf("inline blocks = %d, want 1", len(reply.Inline))
	}
	if got := reply.Inline[0]; got.Kind != contract.BlockKind("text") || got.MIME != "text/plain" || got.Text == "" {
		t.Errorf("real text handler block = %+v", got)
	}

	// imageResult is the shared constructor every image-producing handler uses;
	// the caption must carry text/plain and the image must stay first.
	image := imageResult([]byte{1, 2, 3}, "image/gif", "recording ready")
	imageReply, err := (&Service{}).replyFor(image, contract.TaskInfo{ID: "task-2"})
	if err != nil {
		t.Fatalf("image reply: %v", err)
	}
	if len(imageReply.Inline) != 2 {
		t.Fatalf("inline blocks = %d, want 2", len(imageReply.Inline))
	}
	first, second := imageReply.Inline[0], imageReply.Inline[1]
	if first.Kind != contract.BlockKind("image") || first.MIME != "image/gif" || len(first.Data) != 3 || first.Text != "" {
		t.Errorf("image block = %+v", first)
	}
	if second.Kind != contract.BlockKind("text") || second.MIME != "text/plain" || second.Text != "recording ready" {
		t.Errorf("text block = %+v", second)
	}

	// replyFor also defaults a producer that forgot the MIME, so an agent block
	// cannot reach a client with an empty type.
	defaulted, err := (&Service{}).replyFor(toolResult{Content: []contentBlock{{Type: "text", Text: "bare"}}}, contract.TaskInfo{})
	if err != nil {
		t.Fatalf("defaulted reply: %v", err)
	}
	if len(defaulted.Inline) != 1 || defaulted.Inline[0].MIME != "text/plain" {
		t.Errorf("defaulted text block = %+v", defaulted.Inline)
	}
}

// A text block larger than the frozen inline limit must be cut to the limit
// with a visible marker, never allowed to reach an MCP client as a schema
// violation, and never split mid-rune.
func TestReplyBoundsOversizedTextBlock(t *testing.T) {
	long := strings.Repeat("данные ", 20000)
	if len(long) <= 100*1024 {
		t.Fatalf("fixture is %d bytes, want over 100 KB", len(long))
	}
	reply, err := (&Service{}).replyFor(toolResult{Content: []contentBlock{{Type: "text", Text: long, MIME: "text/plain"}}}, contract.TaskInfo{})
	if err != nil {
		t.Fatalf("oversized text reply: %v", err)
	}
	if len(reply.Inline) != 1 {
		t.Fatalf("inline blocks = %d, want 1", len(reply.Inline))
	}
	text := reply.Inline[0].Text
	if got := utf8.RuneCountInString(text); got != inlineTextLimit {
		t.Fatalf("bounded text is %d code points, want exactly %d", got, inlineTextLimit)
	}
	if !utf8.ValidString(text) {
		t.Fatal("bounded text is not valid UTF-8")
	}
	if !strings.HasSuffix(text, inlineTextMarker) {
		t.Fatalf("bounded text has no truncation marker, tail %q", text[len(text)-80:])
	}
	if !strings.HasPrefix(long, strings.TrimSuffix(text, inlineTextMarker)) {
		t.Fatal("bounded text is not a prefix of the original")
	}

	short, err := (&Service{}).replyFor(toolResult{Content: []contentBlock{{Type: "text", Text: "short", MIME: "text/plain"}}}, contract.TaskInfo{})
	if err != nil {
		t.Fatalf("short text reply: %v", err)
	}
	if got := short.Inline[0].Text; got != "short" {
		t.Fatalf("short text was rewritten to %q", got)
	}
}
