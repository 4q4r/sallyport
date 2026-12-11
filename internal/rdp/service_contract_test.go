package rdp

import (
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

func contractTestLimits() contract.Limits {
	return contract.Limits{
		MaxArgumentBytes: 1 << 20,
		ListItemsMax:     100,
		Input:            contract.InputLimits{MaxUploadBytes: 1 << 20, ChunkBytes: 1024},
		RDP: contract.RDPLimits{
			ToolTimeout:     3 * time.Minute,
			ToolTimeoutMax:  10 * time.Minute,
			ShellTimeout:    10 * time.Minute,
			ShellTimeoutMax: 10 * time.Minute,
			MaxImagePixels:  1920 * 1080,
			MaxImageWidth:   4096,
			MaxElements:     50,
		},
	}
}

// The IF-1 selectors, ranges and sentinels the facade relies on. Every case
// goes through the same decode path a direct Go caller or wire caller uses.
func TestIF1SelectorsRangesAndSentinels(t *testing.T) {
	selector := `"connection_id":"` + strings.Repeat("a", 32) + `"`
	local := `"local_target_ref":"` + strings.Repeat("b", 32) + `"`
	task := `"task_id":"` + strings.Repeat("c", 32) + `"`

	cases := []struct {
		name    string
		tool    contract.ToolName
		raw     string
		wantErr string
	}{
		// Click: exactly one coordinate pair or element.
		{"click coordinates", "rdp_click", `{` + selector + `,"x":5,"y":6}`, ""},
		{"click negative coordinates", "rdp_click", `{` + selector + `,"x":-5,"y":-6}`, ""},
		{"click element", "rdp_click", `{` + selector + `,"element":3}`, ""},
		{"click both selectors", "rdp_click", `{` + selector + `,"element":3,"x":1,"y":2}`, "exactly one"},
		{"click no selector", "rdp_click", `{` + selector + `}`, "exactly one"},
		{"click unpaired x", "rdp_click", `{` + selector + `,"x":1}`, "provide both coordinates"},

		// Region: all four flat edges or the all-zero sentinel.
		{"region complete", "rdp_ocr", `{` + selector + `,"left":0,"top":0,"right":100,"bottom":100}`, ""},
		{"region all-zero sentinel", "rdp_ocr", `{` + selector + `,"left":0,"top":0,"right":0,"bottom":0}`, ""},
		{"region partial", "rdp_ocr", `{` + selector + `,"left":0,"right":100}`, "all four flat edges"},
		{"region inverted", "rdp_ocr", `{` + selector + `,"left":10,"top":10,"right":5,"bottom":5}`, "dimensions exceed"},

		// Type: paired coordinates, with 0,0 as the sentinel.
		{"type pair", "rdp_type", `{` + selector + `,"text":"hi","x":10,"y":20}`, ""},
		{"type zero sentinel", "rdp_type", `{` + selector + `,"text":"hi","x":0,"y":0}`, ""},
		{"type unpaired", "rdp_type", `{` + selector + `,"text":"hi","y":20}`, "provide both coordinates"},

		// Move drag requires both starts and rejects unused ones.
		{"move drag", "rdp_move", `{` + selector + `,"drag":true,"start_x":1,"start_y":2,"x":3,"y":4}`, ""},
		{"move drag without start", "rdp_move", `{` + selector + `,"drag":true,"x":3,"y":4}`, "drag requires"},
		{"move start without drag", "rdp_move", `{` + selector + `,"start_x":1,"start_y":2,"x":3,"y":4}`, "drag requires"},
		{"move delta overflow", "rdp_move", `{` + selector + `,"drag":true,"start_x":-1,"start_y":0,"x":2147483647,"y":0}`, "int32"},

		// XOR selectors.
		{"focus title", "rdp_focus_window", `{` + selector + `,"title":"Notepad"}`, ""},
		{"focus handle", "rdp_focus_window", `{` + selector + `,"handle":42}`, ""},
		{"focus both", "rdp_focus_window", `{` + selector + `,"title":"Notepad","handle":42}`, "exactly one"},
		{"focus neither", "rdp_focus_window", `{` + selector + `}`, "exactly one"},
		{"kill pid", "rdp_kill_process", `{` + selector + `,"pid":42}`, ""},
		{"kill both", "rdp_kill_process", `{` + selector + `,"pid":42,"name":"x.exe"}`, "exactly one"},
		{"sound path", "rdp_play_sound", `{` + selector + `,"path":"C:\\a.wav"}`, ""},
		{"sound url", "rdp_play_sound", `{` + selector + `,"url":"https://example.com/a.wav"}`, ""},
		{"sound both", "rdp_play_sound", `{` + selector + `,"path":"a","url":"https://example.com/a"}`, "exactly one"},

		// FileUpload source XOR, with the empty-base64 sentinel allowed.
		{"upload empty base64", "rdp_file_upload", `{` + selector + `,"path":"C:\\x","data_base64":""}`, ""},
		{"upload local_path needs remote", "rdp_file_upload", `{` + local + `,"path":"C:\\x","local_path":"/tmp/x"}`, "remote controller endpoint"},
		{"upload neither source", "rdp_file_upload", `{` + selector + `,"path":"C:\\x"}`, "exactly one"},
		{"upload both sources", "rdp_file_upload", `{` + selector + `,"path":"C:\\x","data_base64":"","local_path":"/tmp/x"}`, "exactly one"},
		{"upload noncanonical base64", "rdp_file_upload", `{` + selector + `,"path":"C:\\x","data_base64":"a"}`, "canonical padded base64"},

		// App actions carry disjoint fields.
		{"app launch", "rdp_app", `{` + selector + `,"action":"launch","name":"notepad"}`, ""},
		{"app launch needs name", "rdp_app", `{` + selector + `,"action":"launch"}`, "launch requires name"},
		{"app launch rejects handle", "rdp_app", `{` + selector + `,"action":"launch","name":"notepad","handle":1}`, "not allowed for launch"},
		{"app switch both", "rdp_app", `{` + selector + `,"action":"switch","name":"a","handle":1}`, "exactly one"},
		{"app resize needs width", "rdp_app", `{` + selector + `,"action":"resize","handle":1,"height":100}`, "required for resize"},
		{"app resize rejects name", "rdp_app", `{` + selector + `,"action":"resize","handle":1,"width":100,"height":100,"name":"a"}`, "not allowed for resize"},

		// Keyboard and registry enums.
		{"shortcut valid", "rdp_shortcut", `{` + selector + `,"keys":"ctrl+alt+delete"}`, ""},
		{"shortcut unknown key", "rdp_shortcut", `{` + selector + `,"keys":"ctrl+notakey"}`, "supported plus-separated key names"},
		{"reg read valid root", "rdp_reg_read", `{` + selector + `,"key":"HKLM\\Software\\X","value_name":""}`, ""},
		{"reg read invalid root", "rdp_reg_read", `{` + selector + `,"key":"HKXX\\Software","value_name":""}`, "unsupported registry root"},
		{"reg write dword", "rdp_reg_write", `{` + selector + `,"key":"HKCU\\Software\\X","value_name":"v","data":"42","reg_type":"REG_DWORD"}`, ""},
		{"reg write bad dword", "rdp_reg_write", `{` + selector + `,"key":"HKCU\\Software\\X","value_name":"v","data":"nope","reg_type":"REG_DWORD"}`, "unsigned dword"},

		// Task selectors: a specific handle is exclusive.
		{"task status by id", "rdp_get_task_status", `{` + task + `}`, ""},
		{"task status raw id", "rdp_get_task_status", `{"task_id":"raw"}`, "expected 32 lowercase hex"},
		{"task status id plus selector", "rdp_get_task_status", `{` + task + `,` + selector + `}`, "not allowed with a specific task_id"},
		{"task status history", "rdp_get_task_status", `{` + selector + `}`, ""},
		{"task history missing selector", "rdp_get_task_status", `{}`, "exactly one"},

		// Endpoint selector and pagination ranges.
		{"both endpoint selectors", "rdp_list_processes", `{` + selector + `,` + local + `}`, "exactly one complete selector"},
		{"raw endpoint handle", "rdp_list_processes", `{"connection_id":"raw"}`, "string outside Unicode code point length bound"},
		{"non-ascii cursor", "rdp_get_running_tasks", `{` + selector + `,"cursor":"é"}`, "opaque ascii cursor"},
		{"negative limit", "rdp_get_running_tasks", `{` + selector + `,"limit":-1}`, "integer outside"},
		{"unknown field", "rdp_list_processes", `{` + selector + `,"bogus":1}`, "unknown"},
		{"timeout zero", "rdp_list_processes", `{` + selector + `,"timeout_seconds":0}`, "integer outside allowed range"},
		{"timeout above max", "rdp_list_processes", `{` + selector + `,"timeout_seconds":9999}`, "timeout"},
	}

	limits := contractTestLimits()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := toolargs.DecodeRDP(tc.tool, []byte(tc.raw), limits)
			if err == nil {
				err = toolargs.ValidateRDP(req, limits)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid request rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// A strict request decoded from the wire must round-trip through the same
// validator a direct Go caller hits, so the two entry paths cannot drift.
func TestDecodedAndDirectRequestsAgree(t *testing.T) {
	limits := contractTestLimits()
	selector := contract.ConnectionID(strings.Repeat("a", 32))
	raw := `{"connection_id":"` + string(selector) + `","x":5,"y":6}`
	decoded, err := toolargs.DecodeRDP("rdp_click", []byte(raw), limits)
	if err != nil {
		t.Fatal(err)
	}
	direct := toolargs.RDPRequest{
		Name:     "rdp_click",
		Endpoint: contract.Endpoint{ConnectionID: selector},
		Arguments: toolargs.ClickArgs{
			Point:  toolargs.Optional[toolargs.Point]{Present: true, Value: toolargs.Point{X: 5, Y: 6}},
			Button: toolargs.Optional[string]{Present: true, Value: "left"},
			Action: toolargs.Optional[string]{Present: true, Value: "click"},
		},
	}
	if err := toolargs.ValidateRDP(direct, limits); err != nil {
		t.Fatalf("direct request rejected: %v", err)
	}
	if decoded.Name != direct.Name || decoded.Endpoint != direct.Endpoint {
		t.Fatalf("decoded %+v, direct %+v", decoded, direct)
	}
}
