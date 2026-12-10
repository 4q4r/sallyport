package toolargs

import (
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

var specificationCache sync.Map // contract.Limits -> map[contract.ToolName]toolSpec

// specifications returns the tool specifications for the effective limits.
// Results are cached per limits value and shared between calls: callers must
// treat the returned map, its toolSpec values and their fields maps as
// immutable and must not mutate them.
func specifications(limits contract.Limits) map[contract.ToolName]toolSpec {
	if cached, ok := specificationCache.Load(limits); ok {
		return cached.(map[contract.ToolName]toolSpec)
	}
	built := buildSpecifications(limits)
	actual, _ := specificationCache.LoadOrStore(limits, built)
	return actual.(map[contract.ToolName]toolSpec)
}

// buildSpecifications builds a fresh registry that specifications publishes as
// an immutable, shared value.
func buildSpecifications(limits contract.Limits) map[contract.ToolName]toolSpec {
	result := make(map[contract.ToolName]toolSpec, 75)
	add := func(source, name string, args RDPArguments, defaults map[string]any) {
		spec := toolSpec{source: source, name: contract.ToolName(name), args: args, fields: map[string]fieldSpec{}}
		walkArguments(reflect.ValueOf(args), "", false, true, func(name string, v reflect.Value, optional, _ bool) {
			f := fieldSpec{required: !optional, min: math.MinInt32, max: math.MaxInt32, maxLength: int(min(max(limits.MaxArgumentBytes, 0), math.MaxInt32))}
			switch v.Kind() {
			case reflect.String:
				f.kind = "string"
				f.minLength = 1
			case reflect.Bool:
				f.kind = "boolean"
			case reflect.Float64:
				f.kind = "number"
				f.min = 0
				f.max = 60
			default:
				f.kind = "integer"
				if v.Kind() == reflect.Uint64 {
					f.unsigned = true
				}
				if v.Kind() == reflect.Uint16 {
					f.min = 1
					f.max = 65535
				}
			}
			if name == "cursor" || name == "limit" {
				f.required = false
			}
			spec.fields[name] = f
		})
		for field, value := range defaults {
			f := spec.fields[field]
			if f.kind == "integer" || f.kind == "number" {
				value = rawValue(reflect.ValueOf(value))
			}
			f.def = value
			spec.fields[field] = f
		}
		if source != "CancelTask" {
			spec.fields["connection_id"] = idField()
			spec.fields["local_target_ref"] = idField()
		}
		if source != "Wait" && source != "ScreenRecord" && source != "CancelTask" && source != "GetTaskStatus" && source != "GetRunningTasks" {
			def, max := limits.RDP.ToolTimeout, limits.RDP.ToolTimeoutMax
			if source == "Shell" {
				def, max = limits.RDP.ShellTimeout, limits.RDP.ShellTimeoutMax
			}
			spec.fields["timeout_seconds"] = secondsField(def, max)
		}
		result[spec.name] = spec
	}
	add("Snapshot", "rdp_snapshot", SnapshotArgs{}, map[string]any{"use_vision": true, "quality": int32(75), "max_width": int32(0), "monitor": int32(0), "left": int32(0), "top": int32(0), "right": int32(0), "bottom": int32(0)})
	add("AnnotatedSnapshot", "rdp_annotated_snapshot", AnnotatedSnapshotArgs{}, map[string]any{"max_elements": int32(30), "quality": int32(75), "max_width": int32(0)})
	add("Click", "rdp_click", ClickArgs{}, map[string]any{"button": "left", "action": "click"})
	add("Type", "rdp_type", TypeArgs{}, map[string]any{"x": int32(0), "y": int32(0), "clear": false, "press_enter": false})
	add("Scroll", "rdp_scroll", ScrollArgs{}, map[string]any{"x": int32(0), "y": int32(0), "horizontal": false})
	add("Move", "rdp_move", MoveArgs{}, map[string]any{"drag": false, "start_x": int32(0), "start_y": int32(0), "duration": float64(0.3)})
	add("Shortcut", "rdp_shortcut", ShortcutArgs{}, nil)
	add("Wait", "rdp_wait", WaitArgs{}, map[string]any{"seconds": float64(1)})
	add("FocusWindow", "rdp_focus_window", FocusWindowArgs{}, nil)
	add("MinimizeAll", "rdp_minimize_all", EmptyArgs{}, nil)
	add("App", "rdp_app", AppArgs{}, map[string]any{"action": "launch", "args": ""})
	add("Shell", "rdp_shell", ShellArgs{}, map[string]any{"cwd": ""})
	add("GetClipboard", "rdp_get_clipboard", EmptyArgs{}, nil)
	add("SetClipboard", "rdp_set_clipboard", TextArgs{}, nil)
	add("ListProcesses", "rdp_list_processes", ListProcessesArgs{}, map[string]any{"filter": "", "sort_by": "memory", "limit": int32(30)})
	add("KillProcess", "rdp_kill_process", KillProcessArgs{}, nil)
	add("GetSystemInfo", "rdp_get_system_info", EmptyArgs{}, nil)
	add("ReconnectSession", "rdp_reconnect_session", ReconnectArgs{}, map[string]any{"force": false})
	add("Notification", "rdp_notification", NotificationArgs{}, map[string]any{"title": "win-rdp-mcp", "message": ""})
	add("PlaySound", "rdp_play_sound", PlaySoundArgs{}, nil)
	add("LockScreen", "rdp_lock_screen", EmptyArgs{}, nil)
	add("Scrape", "rdp_scrape", URLArgs{}, nil)
	add("FileRead", "rdp_file_read", FileReadArgs{}, map[string]any{"encoding": "utf-8"})
	add("FileWrite", "rdp_file_write", FileWriteArgs{}, map[string]any{"encoding": "utf-8", "append": false})
	add("FileList", "rdp_file_list", FileListArgs{}, map[string]any{"path": ".", "show_hidden": false})
	add("FileSearch", "rdp_file_search", FileSearchArgs{}, map[string]any{"path": ".", "recursive": true, "limit": int32(50)})
	add("FileDownload", "rdp_file_download", FileDownloadArgs{}, nil)
	add("FileUpload", "rdp_file_upload", FileUploadArgs{}, nil)
	add("RegRead", "rdp_reg_read", RegReadArgs{}, nil)
	add("RegWrite", "rdp_reg_write", RegWriteArgs{}, map[string]any{"reg_type": "REG_SZ"})
	add("ServiceList", "rdp_service_list", FilterArgs{}, map[string]any{"filter": ""})
	add("ServiceStart", "rdp_service_start", NameArgs{}, nil)
	add("ServiceStop", "rdp_service_stop", NameArgs{}, nil)
	add("TaskList", "rdp_task_list", FilterArgs{}, map[string]any{"filter": ""})
	add("TaskCreate", "rdp_task_create", TaskCreateArgs{}, nil)
	add("TaskDelete", "rdp_task_delete", NameArgs{}, nil)
	add("Ping", "rdp_ping", PingArgs{}, map[string]any{"count": int32(4)})
	add("PortCheck", "rdp_port_check", PortCheckArgs{}, map[string]any{"connect_timeout_seconds": float64(5)})
	add("NetConnections", "rdp_net_connections", NetConnectionsArgs{}, map[string]any{"filter": "", "limit": int32(50)})
	add("EventLog", "rdp_event_log", EventLogArgs{}, map[string]any{"log_name": "System", "count": int32(20), "level": ""})
	add("OCR", "rdp_ocr", OCRArgs{}, map[string]any{"left": int32(0), "top": int32(0), "right": int32(0), "bottom": int32(0)})
	add("ScreenRecord", "rdp_screen_record", ScreenRecordArgs{}, map[string]any{"duration": float64(3), "fps": int32(5), "left": int32(0), "top": int32(0), "right": int32(0), "bottom": int32(0), "max_width": int32(800)})
	add("CancelTask", "rdp_cancel_task", TaskCancelArgs{}, nil)
	add("GetTaskStatus", "rdp_get_task_status", TaskStatusArgs{}, map[string]any{"task_id": "", "limit": int32(50)})
	add("GetRunningTasks", "rdp_get_running_tasks", RunningTasksArgs{}, map[string]any{"limit": int32(50)})

	for name, spec := range result {
		for field, f := range spec.fields {
			if field == "command" {
				f.exactContent = true
			}
			switch field {
			case "text", "content", "value_name", "data", "filter", "message", "cwd", "args", "level":
				f.minLength = 0
			case "data_base64":
				f.minLength = 0
				f.pattern = "base64"
			case "quality":
				f.min = 1
				f.max = 100
			case "max_width", "width", "height":
				f.min = 0
				f.max = float64(limits.RDP.MaxImageWidth)
				if field != "max_width" {
					f.min = 1
				}
			case "monitor":
				f.min = 0
			case "element", "pid":
				f.min = 1
			case "amount":
				f.min = math.MinInt32 / 120
				f.max = math.MaxInt32 / 120
			case "limit":
				f.min = 1
				f.max = float64(limits.ListItemsMax)
			case "max_elements":
				f.min = 1
				f.max = float64(limits.RDP.MaxElements)
			case "fps":
				f.min = 1
				f.max = 10
			case "count":
				f.min = 1
				f.max = 1000
				if spec.source == "Ping" {
					f.max = 10
				}
			case "connect_timeout_seconds":
				f.min = 0.1
				f.max = 60
			case "duration":
				if spec.source == "ScreenRecord" {
					f.min = 0.5
					f.max = 10
				}
			case "task_id":
				f.pattern = "handle"
				f.maxLength = 32
				if spec.source == "GetTaskStatus" {
					f.pattern = ""
					f.minLength = 0
				}
			case "cursor":
				f.pattern = "cursor"
				f.minLength = 0
				f.maxLength = 192
			}
			spec.fields[field] = f
		}
		setEnum := func(field string, values ...string) {
			if f, ok := spec.fields[field]; ok {
				f.enum = values
				spec.fields[field] = f
			}
		}
		if spec.source == "Click" {
			setEnum("button", "left", "right", "middle")
			setEnum("action", "click", "double", "hover")
		}
		if spec.source == "App" {
			setEnum("action", "launch", "switch", "resize")
		}
		if spec.source == "RegWrite" {
			f := spec.fields["reg_type"]
			f.normalize = "upper"
			spec.fields["reg_type"] = f
		}
		setEnum("sort_by", "cpu", "memory", "name")
		setEnum("reg_type", "REG_SZ", "REG_EXPAND_SZ", "REG_DWORD", "REG_QWORD", "REG_BINARY", "REG_MULTI_SZ")
		setEnum("schedule", "ONCE", "DAILY", "WEEKLY", "MONTHLY", "ONSTART", "ONLOGON", "ONIDLE")
		setEnum("level", "", "critical", "error", "warning", "information", "verbose")
		if spec.source == "FileRead" {
			setEnum("encoding", "utf-8", "binary")
		}
		if spec.source == "FileWrite" {
			setEnum("encoding", "utf-8")
		}
		result[name] = spec
	}
	addAdditional(result, limits)
	return result
}

func idField() fieldSpec {
	return fieldSpec{kind: "string", minLength: 32, maxLength: 32, pattern: "handle"}
}
func secondsField(def, max time.Duration) fieldSpec {
	return fieldSpec{kind: "integer", min: 1, max: float64(max / time.Second), def: json.Number(strconvSeconds(def))}
}
func strconvSeconds(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }

func addAdditional(result map[contract.ToolName]toolSpec, l contract.Limits) {
	text := func(required bool) fieldSpec {
		return fieldSpec{kind: "string", required: required, minLength: 1, maxLength: int(min(max(l.MaxArgumentBytes, 0), math.MaxInt32))}
	}
	registeredField := text(false)
	registeredField.pattern = "registered"
	registeredField.maxLength = 128
	cursor := text(false)
	cursor.minLength = 0
	cursor.maxLength = 192
	cursor.pattern = "cursor"
	limit := fieldSpec{kind: "integer", min: 1, max: float64(l.ListItemsMax), def: json.Number("50")}
	uploadMax := l.Input.MaxUploadBytes
	size := fieldSpec{kind: "integer", required: true, min: 0, max: float64(uploadMax), integerMax: &uploadMax}
	digest := text(true)
	digest.pattern = "digest"
	digest.maxLength = 64
	id := idField()
	id.required = true
	add := func(name string, fields map[string]fieldSpec) {
		result[contract.ToolName(name)] = toolSpec{name: contract.ToolName(name), fields: fields}
	}
	list := func() map[string]fieldSpec { return map[string]fieldSpec{"cursor": cursor, "limit": limit} }
	add("targets_list", list())
	add("ssh_connect", map[string]fieldSpec{"target_id": registeredField, "host": text(false), "username": text(false), "credential_ref": registeredField, "port": {kind: "integer", min: 1, max: 65535}})
	for _, name := range []string{"ssh_reconnect", "ssh_close", "rdp_close"} {
		add(name, map[string]fieldSpec{"connection_id": id})
	}
	for _, name := range []string{"ssh_connections", "rdp_connections", "rdp_operation_list"} {
		add(name, list())
	}
	exec := map[string]fieldSpec{"connection_id": id, "command": text(false), "upload_id": idField(), "timeout_seconds": secondsField(l.SSH.CommandTimeout, l.SSH.CommandTimeoutMax), "use_login_shell": {kind: "boolean", def: false}, "enable_pty": {kind: "boolean", def: false}, "pty_cols": {kind: "integer", min: 0, max: math.MaxInt32, def: json.Number("80")}, "pty_rows": {kind: "integer", min: 0, max: math.MaxInt32, def: json.Number("24")}}
	command := exec["command"]
	command.exactContent = true
	exec["command"] = command
	add("ssh_execute", exec)
	for _, name := range []string{"ssh_job_status", "ssh_job_cancel"} {
		add(name, map[string]fieldSpec{"job_id": id})
	}
	jobs := list()
	jobs["connection_id"] = id
	add("ssh_jobs", jobs)
	add("ssh_jobs_resume", map[string]fieldSpec{"connection_id": id, "job_ids": {kind: "array", required: true, max: float64(l.ListItemsMax)}})
	add("ssh_upload_begin", map[string]fieldSpec{"connection_id": id, "size_bytes": size, "sha256": digest})
	for _, prefix := range []string{"ssh", "rdp"} {
		data := text(true)
		data.minLength = 4
		data.pattern = "base64"
		data.maxLength = min(base64EncodedLength(l.Input.ChunkBytes), int(min(max(l.MaxArgumentBytes, 0), math.MaxInt32)))
		chunkBytes := l.Input.ChunkBytes
		offset := fieldSpec{kind: "integer", required: true, min: 0, max: float64(uploadMax), integerMax: &uploadMax}
		offset.multipleOf = chunkBytes
		add(prefix+"_upload_chunk", map[string]fieldSpec{"upload_id": id, "offset": offset, "data_base64": data})
		for _, suffix := range []string{"commit", "abort", "status"} {
			add(prefix+"_upload_"+suffix, map[string]fieldSpec{"upload_id": id})
		}
	}
	pageMax := l.Output.PageBytesMax
	page := fieldSpec{kind: "integer", min: 1, max: float64(pageMax), integerMax: &pageMax, def: json.Number(strconv.FormatInt(l.Output.PageBytesDefault, 10))}
	requiredCursor := cursor
	requiredCursor.required = true
	requiredCursor.minLength = 1
	stream := text(true)
	stream.enum = []string{"stdout", "stderr"}
	add("ssh_output_read", map[string]fieldSpec{"job_id": id, "stream": stream, "cursor": requiredCursor, "page_bytes": page})
	for _, name := range []string{"rdp_connect", "rdp_local_target_open"} {
		target := registeredField
		target.required = true
		add(name, map[string]fieldSpec{"target_id": target})
	}
	for _, name := range []string{"rdp_operation_status", "rdp_operation_cancel"} {
		add(name, map[string]fieldSpec{"operation_id": id})
	}
	add("rdp_output_read", map[string]fieldSpec{"result_ref": id, "cursor": requiredCursor, "page_bytes": page})
	add("rdp_output_status", map[string]fieldSpec{"result_ref": id})
	add("rdp_upload_begin", map[string]fieldSpec{"connection_id": idField(), "local_target_ref": idField(), "path": text(true), "size_bytes": size, "sha256": digest})

	required := map[string][]string{
		"ssh_reconnect": {"connection_id"}, "ssh_close": {"connection_id"}, "rdp_close": {"connection_id"},
		"ssh_execute": {"connection_id"}, "ssh_job_status": {"job_id"}, "ssh_job_cancel": {"job_id"}, "ssh_jobs": {"connection_id"},
		"ssh_jobs_resume": {"connection_id", "job_ids"}, "ssh_upload_begin": {"connection_id", "size_bytes", "sha256"},
		"ssh_upload_chunk": {"upload_id", "offset", "data_base64"}, "rdp_upload_chunk": {"upload_id", "offset", "data_base64"},
		"ssh_upload_commit": {"upload_id"}, "ssh_upload_abort": {"upload_id"}, "ssh_upload_status": {"upload_id"},
		"rdp_upload_commit": {"upload_id"}, "rdp_upload_abort": {"upload_id"}, "rdp_upload_status": {"upload_id"},
		"rdp_connect": {"target_id"}, "rdp_local_target_open": {"target_id"},
		"rdp_operation_status": {"operation_id"}, "rdp_operation_cancel": {"operation_id"},
		"ssh_output_read": {"job_id", "stream", "cursor"}, "rdp_output_read": {"result_ref", "cursor"}, "rdp_output_status": {"result_ref"},
		"rdp_upload_begin": {"path", "size_bytes", "sha256"},
	}
	for name, fields := range required {
		spec := result[contract.ToolName(name)]
		for _, field := range fields {
			f := spec.fields[field]
			f.required = true
			spec.fields[field] = f
		}
		result[contract.ToolName(name)] = spec
	}
}

func base64EncodedLength(decodedBytes int64) int {
	if decodedBytes <= 0 {
		return 0
	}
	groups := decodedBytes / 3
	if decodedBytes%3 != 0 {
		groups++
	}
	if groups > math.MaxInt32/4 {
		return math.MaxInt32
	}
	return int(groups * 4)
}
