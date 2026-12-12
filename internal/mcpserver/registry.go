package mcpserver

import (
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// outputSchemasJSON is the frozen public DTO schema fixture copied from
// testdata/contracts/output-schemas.json. A test pins it to that file so the
// embedded copy cannot drift.
//
//go:embed output-schemas.json
var outputSchemasJSON []byte

// descriptor is one immutable registry entry. Dispatch is keyed by name; the
// descriptor owns only protocol-visible metadata.
type descriptor struct {
	name        contract.ToolName
	title       string
	description string
	output      string
	annotations mcp.ToolAnnotations
}

// ann builds truthful hints. Every hint is explicit: the MCP defaults for
// destructiveHint and openWorldHint are true, so omission would overstate
// safety for local state tools.
func ann(title string, readOnly, destructive, idempotent, openWorld bool) mcp.ToolAnnotations {
	return mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    readOnly,
		DestructiveHint: &destructive,
		IdempotentHint:  idempotent,
		OpenWorldHint:   &openWorld,
	}
}

// loadOutputSchemas returns a fresh copy of the embedded public DTO schemas.
func loadOutputSchemas() (map[string]any, error) {
	schemas := map[string]any{}
	if err := json.Unmarshal(outputSchemasJSON, &schemas); err != nil {
		return nil, fmt.Errorf("mcpserver: parse embedded output schemas: %w", err)
	}
	if len(schemas) == 0 {
		return nil, fmt.Errorf("mcpserver: embedded output schemas are empty")
	}
	return schemas, nil
}

// buildRegistry cross-checks the static descriptor table against the toolargs
// inventory and the embedded output schemas. It rejects duplicates, missing
// names, extra names and unknown output schemas before anything is registered
// with the SDK.
func buildRegistry(limits contract.Limits, schemas map[string]any) (map[contract.ToolName]descriptor, error) {
	names := toolargs.Names(limits)
	entries := toolDescriptors()
	registry := make(map[contract.ToolName]descriptor, len(entries))
	for _, d := range entries {
		if d.name == "" || d.title == "" || d.description == "" || d.output == "" {
			return nil, fmt.Errorf("mcpserver: descriptor %q is incomplete", d.name)
		}
		if _, ok := registry[d.name]; ok {
			return nil, fmt.Errorf("mcpserver: duplicate descriptor %q", d.name)
		}
		registry[d.name] = d
	}
	if len(registry) != len(names) {
		return nil, fmt.Errorf("mcpserver: descriptor table has %d tools, toolargs registry has %d", len(registry), len(names))
	}
	for _, name := range names {
		d, ok := registry[name]
		if !ok {
			return nil, fmt.Errorf("mcpserver: tool %q is missing from the descriptor table", name)
		}
		if _, ok := schemas[d.output]; !ok {
			return nil, fmt.Errorf("mcpserver: tool %q references unknown output schema %q", name, d.output)
		}
		if _, err := toolargs.Schema(name, limits); err != nil {
			return nil, fmt.Errorf("mcpserver: input schema for %q: %w", name, err)
		}
	}
	return registry, nil
}

// toolDescriptors is the single frozen inventory: 45 preserved RDP
// capabilities plus 30 lifecycle tools, each registered exactly once.
func toolDescriptors() []descriptor {
	out := make([]descriptor, 0, 75)
	add := func(name contract.ToolName, title, description, output string, a mcp.ToolAnnotations) {
		out = append(out, descriptor{name: name, title: title, description: description, output: output, annotations: a})
	}

	// Shared registry, connection and status tools.
	add("targets_list", "List targets",
		"List the SSH and RDP targets this principal is authorized to use.",
		"TargetPage", ann("List targets", true, false, true, false))
	add("ssh_connect", "Connect SSH",
		"Open a persistent SSH connection to a registered target or an authorized raw endpoint.",
		"ConnectionInfo", ann("Connect SSH", false, false, false, true))
	add("ssh_reconnect", "Reconnect SSH",
		"Reconnect an existing SSH connection without replaying earlier commands or jobs.",
		"ConnectionInfo", ann("Reconnect SSH", false, true, false, true))
	add("ssh_close", "Close SSH",
		"Close an SSH connection and interrupt the jobs it owns.",
		"ConnectionInfo", ann("Close SSH", false, true, true, true))
	add("ssh_connections", "List SSH connections",
		"List this principal's SSH connections.",
		"ConnectionPage", ann("List SSH connections", true, false, true, false))
	add("ssh_execute", "Execute SSH command",
		"Admit an asynchronous SSH command or completed command upload and return its job record.",
		"JobInfo", ann("Execute SSH command", false, true, false, true))
	add("ssh_job_status", "SSH job status",
		"Return the current state and bounded output metadata of one SSH job.",
		"JobInfo", ann("SSH job status", true, false, true, false))
	add("ssh_jobs", "List SSH jobs",
		"List the jobs owned by one SSH connection.",
		"JobPage", ann("List SSH jobs", true, false, true, false))
	add("ssh_job_cancel", "Cancel SSH job",
		"Cancel one SSH job and its owned remote process according to tested semantics.",
		"CancelReceipt", ann("Cancel SSH job", false, true, true, true))
	add("ssh_jobs_resume", "Resume SSH job tracking",
		"Resume status tracking for retained SSH jobs; a command is never replayed.",
		"ResumeReceipt", ann("Resume SSH job tracking", false, false, false, true))
	add("ssh_upload_begin", "Begin SSH command upload",
		"Reserve a staged command upload for one SSH connection.",
		"UploadInfo", ann("Begin SSH command upload", false, false, true, false))
	add("ssh_upload_chunk", "Upload SSH command chunk",
		"Append one canonical base64 chunk at a fixed offset; identical retries return the same receipt.",
		"ChunkReceipt", ann("Upload SSH command chunk", false, false, true, false))
	add("ssh_upload_commit", "Commit SSH command upload",
		"Commit a staged command upload so one later execute can use it as its command.",
		"UploadInfo", ann("Commit SSH command upload", false, false, true, true))
	add("ssh_upload_abort", "Abort SSH command upload",
		"Abort and discard a staged command upload.",
		"UploadInfo", ann("Abort SSH command upload", false, true, true, false))
	add("ssh_upload_status", "SSH command upload status",
		"Return the retained state of one staged command upload.",
		"UploadInfo", ann("SSH command upload status", true, false, true, false))
	add("ssh_output_read", "Read SSH output page",
		"Read one bounded page from a job stream; reading advances the consuming cursor.",
		"Page", ann("Read SSH output page", false, false, false, false))
	add("rdp_connect", "Connect RDP",
		"Open a persistent RDP connection to one registered target.",
		"ConnectionInfo", ann("Connect RDP", false, false, false, true))
	add("rdp_close", "Close RDP",
		"Close an RDP connection and stop the work it owns.",
		"ConnectionInfo", ann("Close RDP", false, true, true, true))
	add("rdp_connections", "List RDP connections",
		"List this principal's RDP connections.",
		"ConnectionPage", ann("List RDP connections", true, false, true, false))
	add("rdp_local_target_open", "Open local RDP target",
		"Acquire the local-target handle used by RDPVC uploads and local operations.",
		"LocalTargetInfo", ann("Open local RDP target", false, false, false, true))
	add("rdp_operation_status", "RDP operation status",
		"Return the current state of one managed RDP operation.",
		"OperationInfo", ann("RDP operation status", true, false, true, false))
	add("rdp_operation_list", "List RDP operations",
		"List this principal's managed RDP operations.",
		"OperationPage", ann("List RDP operations", true, false, true, false))
	add("rdp_operation_cancel", "Cancel RDP operation",
		"Cancel one managed RDP operation and report the cleanup outcome.",
		"CancelReceipt", ann("Cancel RDP operation", false, true, true, true))
	add("rdp_output_read", "Read RDP result page",
		"Read one bounded page from a retained RDP result; reading acknowledges consumed bytes.",
		"Page", ann("Read RDP result page", false, false, false, false))
	add("rdp_output_status", "RDP result status",
		"Return the retained streams and integrity state of one RDP result.",
		"ResultInfo", ann("RDP result status", true, false, true, false))
	add("rdp_upload_begin", "Begin RDP file upload",
		"Reserve a staged file upload to a remote path through one RDP connection or local target.",
		"UploadInfo", ann("Begin RDP file upload", false, false, true, true))
	add("rdp_upload_chunk", "Upload RDP file chunk",
		"Append one canonical base64 chunk at a fixed offset; identical retries return the same receipt.",
		"ChunkReceipt", ann("Upload RDP file chunk", false, false, true, true))
	add("rdp_upload_commit", "Commit RDP file upload",
		"Commit a staged file upload as one atomic replacement attempt.",
		"UploadInfo", ann("Commit RDP file upload", false, true, true, true))
	add("rdp_upload_abort", "Abort RDP file upload",
		"Abort and discard a staged RDP file upload.",
		"UploadInfo", ann("Abort RDP file upload", false, true, true, true))
	add("rdp_upload_status", "RDP file upload status",
		"Return the retained state of one staged RDP file upload.",
		"UploadInfo", ann("RDP file upload status", true, false, true, false))

	// Preserved RDP capabilities.
	add("rdp_snapshot", "RDP snapshot",
		"Capture the remote desktop as one inline image, delivered once as MCP image content and scaled to fit the response budget when required; region and downscale options are honored.",
		"RDPReply", ann("RDP snapshot", false, false, false, true))
	add("rdp_annotated_snapshot", "Annotated RDP snapshot",
		"Capture the remote desktop with a numbered element map for later element actions.",
		"RDPReply", ann("Annotated RDP snapshot", false, false, false, true))
	add("rdp_click", "Click",
		"Click, double-click or hover at a coordinate or on a numbered element.",
		"RDPReply", ann("Click", false, true, false, true))
	add("rdp_type", "Type text",
		"Type text into the remote session, optionally clicking a coordinate first.",
		"RDPReply", ann("Type text", false, true, false, true))
	add("rdp_scroll", "Scroll",
		"Scroll the remote session by bounded wheel steps.",
		"RDPReply", ann("Scroll", false, true, false, true))
	add("rdp_move", "Move mouse",
		"Move the mouse, optionally dragging from a start coordinate.",
		"RDPReply", ann("Move mouse", false, true, false, true))
	add("rdp_shortcut", "Keyboard shortcut",
		"Send a supported keyboard shortcut to the remote session.",
		"RDPReply", ann("Keyboard shortcut", false, true, false, true))
	add("rdp_wait", "Wait",
		"Wait for the requested number of seconds before returning.",
		"RDPReply", ann("Wait", false, false, true, true))
	add("rdp_focus_window", "Focus window",
		"Focus a remote window by exact title or handle.",
		"RDPReply", ann("Focus window", false, false, true, true))
	add("rdp_minimize_all", "Minimize all windows",
		"Minimize every window on the remote desktop.",
		"RDPReply", ann("Minimize all windows", false, false, true, true))
	add("rdp_app", "Application control",
		"Launch, switch to or resize one application window.",
		"RDPReply", ann("Application control", false, false, false, true))
	add("rdp_shell", "Remote shell",
		"Run one shell command on the remote host and return its bounded output.",
		"RDPReply", ann("Remote shell", false, true, false, true))
	add("rdp_get_clipboard", "Read clipboard",
		"Read the remote clipboard text.",
		"RDPReply", ann("Read clipboard", false, false, true, true))
	add("rdp_set_clipboard", "Set clipboard",
		"Replace the remote clipboard text.",
		"RDPReply", ann("Set clipboard", false, true, false, true))
	add("rdp_list_processes", "List processes",
		"List remote processes with bounded ordering and count.",
		"RDPReply", ann("List processes", true, false, true, true))
	add("rdp_kill_process", "Kill process",
		"Terminate one remote process by PID or exact name.",
		"RDPReply", ann("Kill process", false, true, false, true))
	add("rdp_get_system_info", "System information",
		"Read remote system and session information.",
		"RDPReply", ann("System information", true, false, true, true))
	add("rdp_reconnect_session", "Reconnect RDP session",
		"Reconnect the current RDP session; this is not a replay of earlier actions.",
		"RDPReply", ann("Reconnect RDP session", false, true, false, true))
	add("rdp_notification", "Show notification",
		"Show a notification on the remote desktop.",
		"RDPReply", ann("Show notification", false, false, false, true))
	add("rdp_play_sound", "Play sound",
		"Play a sound on the remote host from a path or URL.",
		"RDPReply", ann("Play sound", false, false, false, true))
	add("rdp_lock_screen", "Lock screen",
		"Lock the remote Windows session.",
		"RDPReply", ann("Lock screen", false, true, false, true))
	add("rdp_scrape", "Scrape URL",
		"Fetch a URL from the remote session and return its bounded text content.",
		"RDPReply", ann("Scrape URL", true, false, true, true))
	add("rdp_file_read", "Read remote file",
		"Read a remote file as utf-8 text or base64; large results use an opaque reference.",
		"RDPReply", ann("Read remote file", true, false, true, true))
	add("rdp_file_write", "Write remote file",
		"Write, append to or replace a remote file.",
		"RDPReply", ann("Write remote file", false, true, false, true))
	add("rdp_file_list", "List remote directory",
		"List one remote directory with hidden-file control.",
		"RDPReply", ann("List remote directory", true, false, true, true))
	add("rdp_file_search", "Search remote files",
		"Search remote files by pattern within a bounded result limit.",
		"RDPReply", ann("Search remote files", true, false, true, true))
	add("rdp_file_download", "Download remote file",
		"Download a remote file; large transfers expose an opaque result reference first.",
		"RDPReply", ann("Download remote file", true, false, true, true))
	add("rdp_file_upload", "Upload remote file",
		"Upload bytes or one local file to a remote path.",
		"RDPReply", ann("Upload remote file", false, true, false, true))
	add("rdp_reg_read", "Read registry value",
		"Read one remote registry value.",
		"RDPReply", ann("Read registry value", true, false, true, true))
	add("rdp_reg_write", "Write registry value",
		"Write one remote registry value with an explicit registry type.",
		"RDPReply", ann("Write registry value", false, true, false, true))
	add("rdp_service_list", "List services",
		"List remote Windows services with a bounded filter.",
		"RDPReply", ann("List services", true, false, true, true))
	add("rdp_service_start", "Start service",
		"Start one remote Windows service.",
		"RDPReply", ann("Start service", false, true, false, true))
	add("rdp_service_stop", "Stop service",
		"Stop one remote Windows service.",
		"RDPReply", ann("Stop service", false, true, false, true))
	add("rdp_task_list", "List scheduled tasks",
		"List remote scheduled tasks with a bounded filter.",
		"RDPReply", ann("List scheduled tasks", true, false, true, true))
	add("rdp_task_create", "Create scheduled task",
		"Create one remote scheduled task with an explicit schedule.",
		"RDPReply", ann("Create scheduled task", false, true, false, true))
	add("rdp_task_delete", "Delete scheduled task",
		"Delete one remote scheduled task by name.",
		"RDPReply", ann("Delete scheduled task", false, true, false, true))
	add("rdp_ping", "Ping",
		"Ping a host from the remote session with a bounded packet count.",
		"RDPReply", ann("Ping", true, false, true, true))
	add("rdp_port_check", "Check TCP port",
		"Check TCP reachability of a host and port from the remote session.",
		"RDPReply", ann("Check TCP port", true, false, true, true))
	add("rdp_net_connections", "List network connections",
		"List remote network connections with a bounded filter and limit.",
		"RDPReply", ann("List network connections", true, false, true, true))
	add("rdp_event_log", "Read event log",
		"Read bounded entries from one remote event log.",
		"RDPReply", ann("Read event log", true, false, true, true))
	add("rdp_ocr", "Screen OCR",
		"Recognize text in a bounded region of the remote screen.",
		"RDPReply", ann("Screen OCR", false, false, false, true))
	add("rdp_screen_record", "Record screen",
		"Record the remote screen as a bounded GIF with ordered MIME metadata.",
		"RDPReply", ann("Record screen", false, false, false, true))
	add("rdp_cancel_task", "Cancel remote task",
		"Cancel one associated remote task through its public task ID.",
		"RDPReply", ann("Cancel remote task", false, true, true, true))
	add("rdp_get_task_status", "Remote task status",
		"Return one associated task or a bounded task history page.",
		"RDPReply", ann("Remote task status", true, false, true, false))
	add("rdp_get_running_tasks", "List running remote tasks",
		"List pending and running tasks for one connection or local target.",
		"RDPReply", ann("List running remote tasks", true, false, true, false))

	return out
}

// preservedRDP is the frozen set of 45 capabilities that keep their legacy
// names and route through the typed RDP Invoke facade. It is deliberately
// explicit: a name added to the descriptor table without a decision here would
// not silently inherit the wrong dispatch path.
var preservedRDP = map[contract.ToolName]struct{}{
	"rdp_snapshot": {}, "rdp_annotated_snapshot": {}, "rdp_click": {}, "rdp_type": {},
	"rdp_scroll": {}, "rdp_move": {}, "rdp_shortcut": {}, "rdp_wait": {},
	"rdp_focus_window": {}, "rdp_minimize_all": {}, "rdp_app": {}, "rdp_shell": {},
	"rdp_get_clipboard": {}, "rdp_set_clipboard": {}, "rdp_list_processes": {},
	"rdp_kill_process": {}, "rdp_get_system_info": {}, "rdp_reconnect_session": {},
	"rdp_notification": {}, "rdp_play_sound": {}, "rdp_lock_screen": {}, "rdp_scrape": {},
	"rdp_file_read": {}, "rdp_file_write": {}, "rdp_file_list": {}, "rdp_file_search": {},
	"rdp_file_download": {}, "rdp_file_upload": {}, "rdp_reg_read": {}, "rdp_reg_write": {},
	"rdp_service_list": {}, "rdp_service_start": {}, "rdp_service_stop": {},
	"rdp_task_list": {}, "rdp_task_create": {}, "rdp_task_delete": {}, "rdp_ping": {},
	"rdp_port_check": {}, "rdp_net_connections": {}, "rdp_event_log": {}, "rdp_ocr": {},
	"rdp_screen_record": {}, "rdp_cancel_task": {}, "rdp_get_task_status": {},
	"rdp_get_running_tasks": {},
}
