package toolargs

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func DecodeSSHExecute(raw []byte, limits contract.Limits) (SSHExecute, error) {
	spec := specifications(limits)["ssh_execute"]
	values, err := strictObject(raw, spec, limits)
	if err != nil {
		return SSHExecute{}, err
	}
	n, err := validateFields(spec, values, limits)
	if err != nil {
		return SSHExecute{}, err
	}
	req := SSHExecute{ConnectionID: contract.ConnectionID(stringValue(n, "connection_id")), Options: ExecuteOptions{UseLoginShell: boolValue(n, "use_login_shell"), EnablePTY: boolValue(n, "enable_pty"), PTYCols: int32(intValue(n, "pty_cols")), PTYRows: int32(intValue(n, "pty_rows"))}}
	if _, ok := values["command"]; ok {
		x := stringValue(n, "command")
		req.Command = &x
	}
	if _, ok := values["upload_id"]; ok {
		x := contract.UploadID(stringValue(n, "upload_id"))
		req.UploadID = &x
	}
	if _, ok := values["timeout_seconds"]; ok {
		x := int32(intValue(n, "timeout_seconds"))
		req.Options.TimeoutSeconds = &x
	}
	if req.Options.PTYCols == 0 {
		req.Options.PTYCols = 80
	}
	if req.Options.PTYRows == 0 {
		req.Options.PTYRows = 24
	}
	if err := ValidateSSHExecute(req, limits); err != nil {
		return SSHExecute{}, err
	}
	return req, nil
}

func ValidateSSHExecute(req SSHExecute, limits contract.Limits) error {
	if !opaque(string(req.ConnectionID)) {
		return argError("connection_id", "expected 32 lowercase hex characters")
	}
	if (req.Command == nil) == (req.UploadID == nil) {
		return argError("command", "provide exactly one command or upload_id")
	}
	if req.Command != nil && (*req.Command == "" || limits.MaxArgumentBytes <= 0 || int64(len(*req.Command)) > limits.MaxArgumentBytes) {
		return argError("command", "expected nonempty bounded command")
	}
	if req.UploadID != nil && !opaque(string(*req.UploadID)) {
		return argError("upload_id", "expected 32 lowercase hex characters")
	}
	if req.Options.PTYCols < 0 || req.Options.PTYRows < 0 {
		return argError("pty_cols", "expected zero or positive int32 dimensions")
	}
	if err := timeout(req.Options.TimeoutSeconds, limits.SSH.CommandTimeout, limits.SSH.CommandTimeoutMax); err != nil {
		return err
	}
	// Direct Go values have no wire-presence bits for these four options. Count
	// their minimal equivalent encoding; decode already bounded the exact raw
	// object before defaults. Do not charge absent defaults a second time.
	values := map[string]any{"connection_id": string(req.ConnectionID)}
	if req.Options.UseLoginShell {
		values["use_login_shell"] = true
	}
	if req.Options.EnablePTY {
		values["enable_pty"] = true
	}
	if req.Options.PTYCols != 0 && req.Options.PTYCols != 80 {
		values["pty_cols"] = json.Number(fmt.Sprint(req.Options.PTYCols))
	}
	if req.Options.PTYRows != 0 && req.Options.PTYRows != 24 {
		values["pty_rows"] = json.Number(fmt.Sprint(req.Options.PTYRows))
	}
	if req.Command != nil {
		values["command"] = *req.Command
	}
	if req.UploadID != nil {
		values["upload_id"] = string(*req.UploadID)
	}
	if req.Options.TimeoutSeconds != nil {
		values["timeout_seconds"] = json.Number(fmt.Sprint(*req.Options.TimeoutSeconds))
	}
	_, err := validateFields(specifications(limits)["ssh_execute"], values, limits)
	return err
}

func argError(field, message string) error { return fmt.Errorf("%s: %s", field, message) }
func opaque(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
func timeout(value *int32, def, max time.Duration) error {
	if def <= 0 || max < def || def%time.Second != 0 || max%time.Second != 0 || int64(max/time.Second) > int64(^uint32(0)>>1) {
		return argError("timeout_seconds", "invalid effective timeout policy")
	}
	if value != nil && (*value < 1 || int64(*value) > int64(max/time.Second)) {
		return argError("timeout_seconds", "expected integer 1..effective maximum seconds")
	}
	return nil
}
