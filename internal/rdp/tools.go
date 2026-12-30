package rdp

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
)

//go:embed package.json
var packageJSON []byte

// Version is the reported product version. Release binaries receive the
// release version at link time with -X; a plain build falls back to the
// embedded package.json metadata.
var Version string

func init() {
	Version = resolveVersion(Version)
}

func resolveVersion(stamped string) string {
	if stamped != "" {
		return stamped
	}
	return versionFromPackage()
}

func versionFromPackage() string {
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(packageJSON, &pkg); err == nil && pkg.Version != "" {
		return pkg.Version
	}
	return "dev"
}

// toolFunc is one tool's implementation. Returning an error marks the call
// failed; the message reaches the caller so it can correct itself.
type toolFunc func(context.Context, arguments) (toolResult, error)

// envToolFunc is a tool that depends on per-endpoint state (the snapshot
// element list and the desktop generation guard).
type envToolFunc func(context.Context, *elementStore, arguments) (toolResult, error)

// handlers maps the stateless source names onto their implementation. The
// stateful snapshot/click tools are in envHandlers so they can take their
// endpoint's element store instead of a package global.
var handlers = map[string]toolFunc{
	"Type":             typeTool,
	"Scroll":           scrollTool,
	"Move":             moveTool,
	"Shortcut":         shortcutTool,
	"Wait":             waitTool,
	"FocusWindow":      focusWindowTool,
	"MinimizeAll":      minimizeAllTool,
	"App":              appTool,
	"Shell":            shellTool,
	"GetClipboard":     getClipboardTool,
	"SetClipboard":     setClipboardTool,
	"ListProcesses":    listProcessesTool,
	"KillProcess":      killProcessTool,
	"GetSystemInfo":    systemInfoTool,
	"ReconnectSession": reconnectSessionTool,
	"Notification":     notificationTool,
	"PlaySound":        playSoundTool,
	"LockScreen":       lockScreenTool,
	"Scrape":           scrapeTool,
	"FileRead":         fileReadTool,
	"FileWrite":        fileWriteTool,
	"FileList":         fileListTool,
	"FileSearch":       fileSearchTool,
	"FileDownload":     fileDownloadTool,
	"FileUpload":       fileUploadTool,
	"RegRead":          regReadTool,
	"RegWrite":         regWriteTool,
	"ServiceList":      serviceListTool,
	"ServiceStart":     serviceStartTool,
	"ServiceStop":      serviceStopTool,
	"TaskList":         taskListTool,
	"TaskCreate":       taskCreateTool,
	"TaskDelete":       taskDeleteTool,
	"Ping":             pingTool,
	"PortCheck":        portCheckTool,
	"NetConnections":   netConnectionsTool,
	"EventLog":         eventLogTool,
	"OCR":              ocrTool,
	"ScreenRecord":     screenRecordTool,
}

var envHandlers = map[string]envToolFunc{
	"Snapshot":          snapshotTool,
	"AnnotatedSnapshot": annotatedSnapshotTool,
	"Click":             clickTool,
}

// invokeHandler runs one stateless handler, rejecting unknown names.
func invokeHandler(ctx context.Context, name string, args arguments) (toolResult, error) {
	if handler, ok := handlers[name]; ok {
		return handler(ctx, args)
	}
	return toolResult{}, fmt.Errorf("unknown tool: %s", name)
}

// invokeEnvHandler runs one stateful handler against the endpoint's store.
func invokeEnvHandler(ctx context.Context, store *elementStore, name string, args arguments) (toolResult, error) {
	if handler, ok := envHandlers[name]; ok {
		return handler(ctx, store, args)
	}
	return toolResult{}, fmt.Errorf("unknown tool: %s", name)
}

// toolNames returns every source name the endpoint can execute.
func sourceToolNames() []string {
	names := make(map[string]bool, len(handlers)+len(envHandlers))
	for name := range handlers {
		names[name] = true
	}
	for name := range envHandlers {
		names[name] = true
	}
	return sortedNames(names)
}

// contractToSource maps the public IF-1 capability name onto the internal
// source handler name. It is the single translation table used by Invoke.
var contractToSource = map[contract.ToolName]string{
	"rdp_snapshot":           "Snapshot",
	"rdp_annotated_snapshot": "AnnotatedSnapshot",
	"rdp_click":              "Click",
	"rdp_type":               "Type",
	"rdp_scroll":             "Scroll",
	"rdp_move":               "Move",
	"rdp_shortcut":           "Shortcut",
	"rdp_wait":               "Wait",
	"rdp_focus_window":       "FocusWindow",
	"rdp_minimize_all":       "MinimizeAll",
	"rdp_app":                "App",
	"rdp_shell":              "Shell",
	"rdp_get_clipboard":      "GetClipboard",
	"rdp_set_clipboard":      "SetClipboard",
	"rdp_list_processes":     "ListProcesses",
	"rdp_kill_process":       "KillProcess",
	"rdp_get_system_info":    "GetSystemInfo",
	"rdp_reconnect_session":  "ReconnectSession",
	"rdp_notification":       "Notification",
	"rdp_play_sound":         "PlaySound",
	"rdp_lock_screen":        "LockScreen",
	"rdp_scrape":             "Scrape",
	"rdp_file_read":          "FileRead",
	"rdp_file_write":         "FileWrite",
	"rdp_file_list":          "FileList",
	"rdp_file_search":        "FileSearch",
	"rdp_file_download":      "FileDownload",
	"rdp_file_upload":        "FileUpload",
	"rdp_reg_read":           "RegRead",
	"rdp_reg_write":          "RegWrite",
	"rdp_service_list":       "ServiceList",
	"rdp_service_start":      "ServiceStart",
	"rdp_service_stop":       "ServiceStop",
	"rdp_task_list":          "TaskList",
	"rdp_task_create":        "TaskCreate",
	"rdp_task_delete":        "TaskDelete",
	"rdp_ping":               "Ping",
	"rdp_port_check":         "PortCheck",
	"rdp_net_connections":    "NetConnections",
	"rdp_event_log":          "EventLog",
	"rdp_ocr":                "OCR",
	"rdp_screen_record":      "ScreenRecord",
	"rdp_cancel_task":        "CancelTask",
	"rdp_get_task_status":    "GetTaskStatus",
	"rdp_get_running_tasks":  "GetRunningTasks",
}

// sourceToContract is the reverse of contractToSource, used by the served
// agent channel to validate inbound calls against the typed registry.
var sourceToContract = func() map[string]contract.ToolName {
	out := make(map[string]contract.ToolName, len(contractToSource))
	for name, source := range contractToSource {
		out[source] = name
	}
	return out
}()

// toolTimeout budgets one call. The value comes from the immutable endpoint
// policy; zero falls back to the documented defaults. There is deliberately no
// package-wide 180-second wrapper hiding Shell's longer selected budget.
func toolTimeout(limits contract.Limits, source string) time.Duration {
	if source == "Shell" {
		if limits.RDP.ShellTimeout > 0 {
			return limits.RDP.ShellTimeout
		}
		return 10 * time.Minute
	}
	if limits.RDP.ToolTimeout > 0 {
		return limits.RDP.ToolTimeout
	}
	return 3 * time.Minute
}
