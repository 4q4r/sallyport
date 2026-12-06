package toolargs

func schemaConstraints(spec toolSpec) []any {
	required := func(fields ...string) map[string]any { return map[string]any{"required": fields} }
	anyPresent := func(fields ...string) map[string]any {
		items := make([]any, len(fields))
		for i, f := range fields {
			items[i] = required(f)
		}
		return map[string]any{"anyOf": items}
	}
	forbid := func(fields ...string) map[string]any { return map[string]any{"not": anyPresent(fields...)} }
	xor := func(a, b string) map[string]any { return map[string]any{"oneOf": []any{required(a), required(b)}} }
	pair := func(a, b string) map[string]any { return map[string]any{"oneOf": []any{required(a, b), forbid(a, b)}} }
	clauses := []any{}
	if spec.source != "" && spec.source != "CancelTask" && spec.source != "GetTaskStatus" {
		clauses = append(clauses, xor("connection_id", "local_target_ref"))
	}
	if _, ok := spec.fields["x"]; ok {
		clauses = append(clauses, pair("x", "y"))
	}
	if _, ok := spec.fields["left"]; ok {
		clauses = append(clauses, map[string]any{"oneOf": []any{required("left", "top", "right", "bottom"), forbid("left", "top", "right", "bottom")}})
	}
	switch spec.source {
	case "Click":
		clauses = append(clauses, xor("x", "element"))
	case "FocusWindow":
		clauses = append(clauses, xor("title", "handle"))
	case "KillProcess":
		clauses = append(clauses, xor("pid", "name"))
	case "PlaySound":
		clauses = append(clauses, xor("path", "url"))
	case "FileUpload":
		clauses = append(clauses, xor("data_base64", "local_path"))
	case "Move":
		clauses = append(clauses, pair("start_x", "start_y"), map[string]any{"if": map[string]any{"required": []string{"drag"}, "properties": map[string]any{"drag": map[string]any{"const": true}}}, "then": required("start_x", "start_y"), "else": forbid("start_x", "start_y")})
	case "App":
		clauses = append(clauses, map[string]any{"if": map[string]any{"properties": map[string]any{"action": map[string]any{"const": "launch"}}}, "then": map[string]any{"allOf": []any{required("name"), forbid("handle", "width", "height")}}}, map[string]any{"if": map[string]any{"required": []string{"action"}, "properties": map[string]any{"action": map[string]any{"const": "switch"}}}, "then": map[string]any{"allOf": []any{xor("name", "handle"), forbid("args", "width", "height")}}}, map[string]any{"if": map[string]any{"required": []string{"action"}, "properties": map[string]any{"action": map[string]any{"const": "resize"}}}, "then": map[string]any{"allOf": []any{required("handle", "width", "height"), forbid("name", "args")}}})
	case "GetTaskStatus":
		clauses = append(clauses, map[string]any{"if": map[string]any{"required": []string{"task_id"}, "properties": map[string]any{"task_id": map[string]any{"minLength": 1}}}, "then": map[string]any{"allOf": []any{forbid("connection_id", "local_target_ref", "cursor", "limit"), map[string]any{"properties": map[string]any{"task_id": map[string]any{"pattern": "^[0-9a-f]{32}$"}}}}}, "else": xor("connection_id", "local_target_ref")})
	}
	if spec.source == "FileUpload" || spec.source == "FileDownload" {
		clauses = append(clauses, map[string]any{"if": required("local_path"), "then": forbid("local_target_ref")})
	}
	switch spec.name {
	case "ssh_execute":
		clauses = append(clauses, xor("command", "upload_id"))
	case "rdp_upload_begin":
		clauses = append(clauses, xor("connection_id", "local_target_ref"))
	case "ssh_connect":
		clauses = append(clauses, map[string]any{"oneOf": []any{map[string]any{"allOf": []any{required("target_id"), forbid("host", "port", "username", "credential_ref")}}, map[string]any{"allOf": []any{required("host", "username", "credential_ref"), forbid("target_id")}}}})
	}
	return clauses
}
