package toolargs

import (
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func rdpRaw(fields string) []byte { return []byte(`{"connection_id":"` + testID + `"` + fields + `}`) }

func capabilityCases() []struct{ source, fields string } {
	return []struct{ source, fields string }{
		{"Snapshot", ""}, {"AnnotatedSnapshot", ""}, {"Click", `,"x":0,"y":0`}, {"Type", `,"text":""`}, {"Scroll", `,"amount":-1`},
		{"Move", `,"x":0,"y":-1`}, {"Shortcut", `,"keys":"ctrl+c"`}, {"Wait", `,"seconds":0`}, {"FocusWindow", `,"title":"title"`}, {"MinimizeAll", ""},
		{"App", `,"name":"notepad.exe"`}, {"Shell", `,"command":"  echo hi\n"`}, {"GetClipboard", ""}, {"SetClipboard", `,"text":""`}, {"ListProcesses", ""},
		{"KillProcess", `,"pid":1`}, {"GetSystemInfo", ""}, {"ReconnectSession", ""}, {"Notification", ""}, {"PlaySound", `,"path":"sound.wav"`},
		{"LockScreen", ""}, {"Scrape", `,"url":"https://example.com/"`}, {"FileRead", `,"path":"file"`}, {"FileWrite", `,"path":"file","content":""`}, {"FileList", ""},
		{"FileSearch", `,"pattern":"*.txt"`}, {"FileDownload", `,"path":"file"`}, {"FileUpload", `,"path":"file","data_base64":""`},
		{"RegRead", `,"key":"HKCU","value_name":""`}, {"RegWrite", `,"key":"HKCU","value_name":"","data":""`}, {"ServiceList", ""},
		{"ServiceStart", `,"name":"service"`}, {"ServiceStop", `,"name":"service"`}, {"TaskList", ""}, {"TaskCreate", `,"name":"task","command":"echo hi","schedule":"ONCE"`},
		{"TaskDelete", `,"name":"task"`}, {"Ping", `,"host":"example.com"`}, {"PortCheck", `,"host":"example.com","port":1`}, {"NetConnections", ""}, {"EventLog", ""},
		{"OCR", ""}, {"ScreenRecord", ""}, {"CancelTask", `,"task_id":"` + testID + `"`}, {"GetTaskStatus", ""}, {"GetRunningTasks", ""},
	}
}

func TestRDPAllCapabilitiesDecodeAndValidate(t *testing.T) {
	cases := capabilityCases()
	if len(cases) != 45 {
		t.Fatal("test inventory changed")
	}
	for _, tc := range cases {
		t.Run(tc.source, func(t *testing.T) {
			var spec toolSpec
			for _, s := range specifications(testLimits()) {
				if s.source == tc.source {
					spec = s
				}
			}
			raw := rdpRaw(tc.fields)
			if tc.source == "CancelTask" {
				raw = []byte(`{"task_id":"` + testID + `"}`)
			}
			req, err := DecodeRDP(spec.name, raw, testLimits())
			if err != nil {
				t.Fatal(err)
			}
			if reflect.TypeOf(req.Arguments) != reflect.TypeOf(spec.args) {
				t.Fatal("wrong variant")
			}
			if err = ValidateRDP(req, testLimits()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRDPSelectorsAndRanges(t *testing.T) {
	cases := []struct {
		name, tool, fields string
		valid              bool
	}{
		{"click element", "rdp_click", `,"element":1`, true},
		{"click negative origin", "rdp_click", `,"x":-2147483648,"y":2147483647`, true},
		{"integral decimal", "rdp_click", `,"x":1.0,"y":2e0`, true},
		{"integral shifted decimal", "rdp_click", `,"x":1.20e1,"y":0e500`, true},
		{"click missing", "rdp_click", "", false}, {"click half", "rdp_click", `,"x":0`, false},
		{"click both", "rdp_click", `,"element":1,"x":0,"y":0`, false},
		{"click zero element", "rdp_click", `,"element":0`, false},
		{"coordinate overflow", "rdp_click", `,"x":2147483648,"y":0`, false},
		{"coordinate fraction", "rdp_click", `,"x":0.1,"y":0`, false},
		{"type partial", "rdp_type", `,"text":"a","x":0`, false},
		{"type explicit false", "rdp_type", `,"text":"","clear":false,"press_enter":false`, true},
		{"scroll sentinel", "rdp_scroll", `,"amount":0,"x":0,"y":0`, true},
		{"scroll checked delta", "rdp_scroll", `,"amount":2147483647`, false},
		{"drag missing start", "rdp_move", `,"x":0,"y":1,"drag":true`, false},
		{"drag complete", "rdp_move", `,"x":0,"y":1,"drag":true,"start_x":-1,"start_y":0`, true},
		{"drag delta overflow", "rdp_move", `,"x":2147483647,"y":1,"drag":true,"start_x":-2147483648,"start_y":0`, false},
		{"unused drag start", "rdp_move", `,"x":0,"y":1,"start_x":0,"start_y":0`, false},
		{"wait zero", "rdp_wait", `,"seconds":0`, true}, {"wait max", "rdp_wait", `,"seconds":60`, true},
		{"wait exceed", "rdp_wait", `,"seconds":60.01`, false}, {"wait null", "rdp_wait", `,"seconds":null`, false},
		{"wait infinity", "rdp_wait", `,"seconds":1e1000`, false}, {"wait forbidden budget", "rdp_wait", `,"timeout_seconds":600`, false},
		{"record lower", "rdp_screen_record", `,"duration":0.5,"fps":1`, true}, {"record upper", "rdp_screen_record", `,"duration":10,"fps":10`, true},
		{"record low", "rdp_screen_record", `,"duration":0.49`, false}, {"record fps fraction", "rdp_screen_record", `,"fps":1.1`, false},
		{"native image zero", "rdp_snapshot", `,"max_width":0,"monitor":0`, true}, {"negative width", "rdp_snapshot", `,"max_width":-1`, false},
		{"region all zero", "rdp_snapshot", `,"left":0,"top":0,"right":0,"bottom":0`, true},
		{"region negative origin", "rdp_snapshot", `,"left":-100,"top":-100,"right":0,"bottom":0`, true},
		{"region partial", "rdp_snapshot", `,"left":0,"top":0,"right":1`, false},
		{"region degenerate", "rdp_ocr", `,"left":1,"top":0,"right":1,"bottom":1`, false},
		{"region checked subtraction", "rdp_ocr", `,"left":-2147483648,"top":0,"right":2147483647,"bottom":1`, false},
		{"region pixel maximum", "rdp_ocr", `,"left":0,"top":0,"right":4096,"bottom":4096`, true},
		{"region pixel overflow", "rdp_ocr", `,"left":0,"top":0,"right":4096,"bottom":4097`, false},
		{"annotated zero", "rdp_annotated_snapshot", `,"max_elements":0`, false}, {"annotated maximum", "rdp_annotated_snapshot", `,"max_elements":500`, true},
		{"focus handle", "rdp_focus_window", `,"handle":1`, true}, {"focus both", "rdp_focus_window", `,"title":"title","handle":1`, false},
		{"focus empty title", "rdp_focus_window", `,"title":""`, false}, {"focus handle fraction", "rdp_focus_window", `,"handle":1.1`, false},
		{"app switch name", "rdp_app", `,"action":"switch","name":"name"`, true}, {"app switch handle", "rdp_app", `,"action":"switch","handle":1`, true},
		{"app resize", "rdp_app", `,"action":"resize","handle":1,"width":100,"height":100`, true},
		{"app incomplete resize", "rdp_app", `,"action":"resize","handle":1,"width":100`, false},
		{"app resize irrelevant", "rdp_app", `,"action":"resize","handle":1,"width":100,"height":100,"name":"x"`, false},
		{"app launch irrelevant", "rdp_app", `,"name":"x","handle":0`, false},
		{"app switch unused args", "rdp_app", `,"action":"switch","name":"x","args":""`, false},
		{"kill exact name", "rdp_kill_process", `,"name":"notepad"`, true}, {"kill both", "rdp_kill_process", `,"pid":1,"name":"name"`, false},
		{"sound url", "rdp_play_sound", `,"url":"https://example.com/a.wav"`, true}, {"sound both", "rdp_play_sound", `,"path":"x","url":"https://example.com"`, false},
		{"url credentials", "rdp_scrape", `,"url":"https://user:pass@example.com"`, false}, {"url scheme", "rdp_scrape", `,"url":"file:///etc/passwd"`, false},
		{"binary read", "rdp_file_read", `,"path":"file","encoding":"binary"`, true}, {"invalid encoding", "rdp_file_read", `,"path":"file","encoding":"latin-1"`, false},
		{"ignored write encoding", "rdp_file_write", `,"path":"file","content":"","encoding":"binary"`, false},
		{"empty file content", "rdp_file_write", `,"path":"file","content":"","append":false`, true},
		{"bad glob", "rdp_file_search", `,"pattern":"["`, false},
		{"empty base64", "rdp_file_upload", `,"path":"file","data_base64":""`, true}, {"upload none", "rdp_file_upload", `,"path":"file"`, false},
		{"upload local", "rdp_file_upload", `,"path":"file","local_path":"file"`, true}, {"upload both", "rdp_file_upload", `,"path":"file","data_base64":"","local_path":"file"`, false},
		{"noncanonical base64", "rdp_file_upload", `,"path":"file","data_base64":"Zh=="`, false}, {"base64 newline", "rdp_file_upload", `,"path":"file","data_base64":"Zg==\n"`, false},
		{"registry default name", "rdp_reg_read", `,"key":"HKCU","value_name":""`, true}, {"registry missing name", "rdp_reg_read", `,"key":"HKCU"`, false},
		{"registry dword", "rdp_reg_write", `,"key":"HKCU","value_name":"","data":"0xffffffff","reg_type":"REG_DWORD"`, true},
		{"registry type lowercase", "rdp_reg_write", `,"key":"HKCU","value_name":"","data":"1","reg_type":"reg_dword"`, true},
		{"registry dword overflow", "rdp_reg_write", `,"key":"HKCU","value_name":"","data":"4294967296","reg_type":"REG_DWORD"`, false},
		{"registry qword max", "rdp_reg_write", `,"key":"HKCU","value_name":"","data":"18446744073709551615","reg_type":"REG_QWORD"`, true},
		{"registry binary invalid", "rdp_reg_write", `,"key":"HKCU","value_name":"","data":"x","reg_type":"REG_BINARY"`, false},
		{"registry root invalid", "rdp_reg_read", `,"key":"UNKNOWN","value_name":""`, false},
		{"schedule enum", "rdp_task_create", `,"name":"x","command":"x","schedule":"DAILY"`, true},
		{"schedule case", "rdp_task_create", `,"name":"x","command":"x","schedule":"daily"`, false},
		{"list default", "rdp_list_processes", "", true}, {"list zero", "rdp_list_processes", `,"limit":0`, false},
		{"list maximum", "rdp_list_processes", `,"limit":1000`, true}, {"list too large", "rdp_list_processes", `,"limit":1001`, false},
		{"ping max", "rdp_ping", `,"host":"host","count":10`, true}, {"ping too large", "rdp_ping", `,"host":"host","count":11`, false},
		{"port max", "rdp_port_check", `,"host":"host","port":65535,"connect_timeout_seconds":0.1`, true},
		{"port zero", "rdp_port_check", `,"host":"host","port":0`, false}, {"socket too low", "rdp_port_check", `,"host":"host","port":22,"connect_timeout_seconds":0.09`, false},
		{"event max", "rdp_event_log", `,"count":1000,"level":""`, true}, {"event too large", "rdp_event_log", `,"count":1001`, false},
		{"shell max timeout", "rdp_shell", `,"command":"echo hi","timeout_seconds":600`, true}, {"shell excessive timeout", "rdp_shell", `,"command":"echo hi","timeout_seconds":601`, false},
		{"shell old timeout", "rdp_shell", `,"command":"echo hi","timeout":30`, false}, {"socket old timeout", "rdp_port_check", `,"host":"host","port":22,"timeout":5`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := rdpRaw(tc.fields)
			req, err := DecodeRDP(contract.ToolName(tc.tool), raw, testLimits())
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
			if err == nil {
				if err = ValidateRDP(req, testLimits()); err != nil {
					t.Fatalf("direct parity: %v", err)
				}
			}
		})
	}
}

func TestRDPTaskAndEndpointAlternatives(t *testing.T) {
	cases := []struct {
		name, tool, raw string
		valid           bool
	}{
		{"specific status", "rdp_get_task_status", `{"task_id":"` + testID + `"}`, true},
		{"specific status endpoint", "rdp_get_task_status", string(rdpRaw(`,"task_id":"` + testID + `"`)), false},
		{"specific status page", "rdp_get_task_status", `{"task_id":"` + testID + `","limit":1}`, false},
		{"history empty scoped", "rdp_get_task_status", string(rdpRaw(`,"task_id":""`)), true},
		{"history absent unscoped", "rdp_get_task_status", `{}`, false},
		{"history empty unscoped", "rdp_get_task_status", `{"task_id":""}`, false},
		{"running local", "rdp_get_running_tasks", `{"local_target_ref":"` + testID + `"}`, true},
		{"running unscoped", "rdp_get_running_tasks", `{}`, false},
		{"cancel specific", "rdp_cancel_task", `{"task_id":"` + testID + `"}`, true},
		{"cancel with endpoint", "rdp_cancel_task", string(rdpRaw(`,"task_id":"` + testID + `"`)), false},
		{"both endpoints", "rdp_minimize_all", string(rdpRaw(`,"local_target_ref":"` + testID + `"`)), false},
		{"no endpoint", "rdp_minimize_all", `{}`, false},
		{"invalid endpoint", "rdp_minimize_all", `{"connection_id":"not-a-handle"}`, false},
		{"local copy rejected", "rdp_file_upload", `{"local_target_ref":"` + testID + `","path":"x","local_path":"x"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := DecodeRDP(contract.ToolName(tc.tool), []byte(tc.raw), testLimits())
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
			if err == nil {
				if err = ValidateRDP(req, testLimits()); err != nil {
					t.Fatalf("direct parity: %v", err)
				}
			}
		})
	}
}

func TestRDPNativeHandleAndDirectValidation(t *testing.T) {
	value := "18446744073709551615"
	valid := strconv.IntSize == 64
	req, err := DecodeRDP("rdp_focus_window", rdpRaw(`,"handle":`+value), testLimits())
	if (err == nil) != valid {
		t.Fatalf("native handle range: %v", err)
	}
	if valid {
		a, ok := req.Arguments.(FocusWindowArgs)
		if !ok || a.Handle.Value != math.MaxUint64 {
			t.Fatal("lossy handle decode")
		}
	}
	for _, req := range []RDPRequest{
		{Name: "rdp_click", Endpoint: contract.Endpoint{ConnectionID: testID}, Arguments: EmptyArgs{}},
		{Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: testID}, Arguments: WaitArgs{Seconds: Optional[float64]{true, math.NaN()}}},
		{Name: "rdp_snapshot", Endpoint: contract.Endpoint{ConnectionID: testID}, Arguments: SnapshotArgs{Region: Optional[Region]{true, Region{math.MinInt32, 0, math.MaxInt32, 1}}}},
		{Name: "rdp_shell", Endpoint: contract.Endpoint{ConnectionID: testID}, Arguments: ShellArgs{Command: strings.Repeat("x", 4<<20)}},
	} {
		if err := ValidateRDP(req, testLimits()); err == nil {
			t.Fatalf("invalid direct call accepted: %s", req.Name)
		}
	}
}

func TestSpecificTaskDirectValidationRejectsHistoryFields(t *testing.T) {
	for _, query := range []contract.ListQuery{{Limit: 1}, {Limit: 50}, {Cursor: "cursor"}} {
		req := RDPRequest{Name: "rdp_get_task_status", Arguments: TaskStatusArgs{TaskID: Optional[contract.TaskID]{Present: true, Value: contract.TaskID(testID)}, List: query}}
		if err := ValidateRDP(req, testLimits()); err == nil {
			t.Fatalf("specific task accepted history query %#v", query)
		}
	}
}

func TestRDPDefaultsAndPresence(t *testing.T) {
	req, err := DecodeRDP("rdp_snapshot", rdpRaw(""), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	a, ok := req.Arguments.(SnapshotArgs)
	if !ok || a.UseVision.Present || !a.UseVision.Value || a.Quality.Present || a.Quality.Value != 75 {
		t.Fatal("absent defaults/presence lost")
	}
	req, err = DecodeRDP("rdp_snapshot", rdpRaw(`,"use_vision":false,"quality":1`), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	a, ok = req.Arguments.(SnapshotArgs)
	if !ok || !a.UseVision.Present || a.UseVision.Value || !a.Quality.Present || a.Quality.Value != 1 {
		t.Fatal("explicit values/presence lost")
	}
}

func TestRegistryEnumNormalizesSourceCase(t *testing.T) {
	req, err := DecodeRDP("rdp_reg_write", rdpRaw(`,"key":"HKCU","value_name":"","data":"1","reg_type":"reg_dword"`), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	args, ok := req.Arguments.(RegWriteArgs)
	if !ok || args.RegType.Value != "REG_DWORD" {
		t.Fatalf("registry type not normalized: %#v", req.Arguments)
	}
}

func TestDirectOptionalDefaultsMustMatchEffectiveDefaults(t *testing.T) {
	bad := RDPRequest{Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: testID}, Arguments: WaitArgs{}}
	if err := ValidateRDP(bad, testLimits()); err == nil {
		t.Fatal("direct absent field with zero Go value bypassed the one-second default")
	}
	good := bad
	good.Arguments = WaitArgs{Seconds: Optional[float64]{Value: 1}}
	if err := ValidateRDP(good, testLimits()); err != nil {
		t.Fatalf("matching absent default rejected: %v", err)
	}
}

func TestDirectEmptyArgumentsRespectObjectByteCeiling(t *testing.T) {
	limits := testLimits()
	limits.MaxArgumentBytes = 1
	if err := ValidateRDP(RDPRequest{Name: "rdp_minimize_all", Arguments: EmptyArgs{}, Endpoint: contract.Endpoint{ConnectionID: testID}}, limits); err == nil {
		t.Fatal("direct empty object passed a ceiling smaller than its JSON representation")
	}
}

func FuzzDecodeRDP(f *testing.F) {
	for _, raw := range []string{string(rdpRaw(`,"x":0,"y":0`)), `{"x":null}`, `{"x":0,"x":1}`, `[]`, `null`} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		req, err := DecodeRDP("rdp_click", []byte(raw), testLimits())
		if err == nil {
			if err := ValidateRDP(req, testLimits()); err != nil {
				t.Fatalf("decoded/direct mismatch: %v", err)
			}
		}
	})
}

func TestEveryRDPFieldRejectsNullAndWrongShape(t *testing.T) {
	for name, spec := range specifications(testLimits()) {
		if spec.source == "" {
			continue
		}
		var base []byte
		for _, tc := range capabilityCases() {
			if tc.source == spec.source {
				base = rdpRaw(tc.fields)
			}
		}
		if spec.source == "CancelTask" {
			base = []byte(`{"task_id":"` + testID + `"}`)
		}
		if _, err := DecodeRDP(name, base, testLimits()); err != nil {
			t.Fatalf("invalid mutation baseline %s: %v", name, err)
		}
		for field := range spec.fields {
			t.Run(string(name)+"/"+field, func(t *testing.T) {
				for _, value := range []string{"null", `{}`, `[]`} {
					var object map[string]json.RawMessage
					if err := json.Unmarshal(base, &object); err != nil {
						t.Fatal(err)
					}
					object[field] = json.RawMessage(value)
					raw, err := json.Marshal(object)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := DecodeRDP(name, raw, testLimits()); err == nil {
						t.Fatalf("accepted %s", raw)
					}
				}
			})
		}
	}
}

func TestIntegralJSONNumbers(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{{"1.0", "1", true}, {"1.2e1", "12", true}, {"1.20e1", "12", true}, {"100e-2", "1", true}, {"1e-1", "", false}, {"-0.0", "0", true}, {"1e999999999", "", false}, {"1e-999999999", "", false}, {"18446744073709551615", "18446744073709551615", true}} {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := decimalInteger(tc.in)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("%s %v", got, ok)
			}
		})
	}
}
