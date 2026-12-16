package toolargs

import (
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

const testID = "0123456789abcdef0123456789abcdef"

// testLimits is an explicit small-limit fixture for schema tests, not the
// shipped defaults; testdata/contracts/input-schemas.json stays the documented
// campaign baseline.
func testLimits() contract.Limits {
	return contract.Limits{
		MaxArgumentBytes: 4 << 20, ListItemsMax: 1000,
		SSH:    contract.SSHLimits{CommandTimeout: 30 * time.Second, CommandTimeoutMax: 600 * time.Second},
		RDP:    contract.RDPLimits{ShellTimeout: 30 * time.Second, ShellTimeoutMax: 600 * time.Second, ToolTimeout: 180 * time.Second, ToolTimeoutMax: 600 * time.Second, MaxElements: 500, MaxImageWidth: 16384, MaxImagePixels: 16777216},
		Input:  contract.InputLimits{ChunkBytes: 65536, MaxUploadBytes: 268435456},
		Output: contract.OutputLimits{PageBytesDefault: 65536, PageBytesMax: 262144},
	}
}

func TestSSHExecuteRejectsAmbiguousJSON(t *testing.T) {
	base := `"connection_id":"` + testID + `","command":"echo hi"`
	cases := []struct{ name, raw string }{
		{"unknown", `{` + base + `,"extra":1}`},
		{"duplicate", `{` + base + `,"command":"other"}`},
		{"escaped duplicate", `{` + base + `,"comm\u0061nd":"other"}`},
		{"case variant", `{` + base + `,"Enable_PTY":true}`},
		{"null boolean", `{` + base + `,"enable_pty":null}`},
		{"null dimension", `{` + base + `,"pty_cols":null}`},
		{"null timeout", `{` + base + `,"timeout_seconds":null}`},
		{"null unselected source", `{` + base + `,"upload_id":null}`},
		{"removed truncation", `{` + base + `,"max_bytes":1}`},
		{"nested", `{` + base + `,"options":{"enable_pty":true}}`},
		{"fraction", `{` + base + `,"pty_rows":1.5}`},
		{"overflow", `{` + base + `,"pty_cols":2147483648}`},
		{"negative", `{` + base + `,"pty_rows":-1}`},
		{"timeout zero", `{` + base + `,"timeout_seconds":0}`},
		{"timeout fraction", `{` + base + `,"timeout_seconds":1.25}`},
		{"string boolean", `{` + base + `,"use_login_shell":"true"}`},
		{"both sources", `{` + base + `,"upload_id":"` + testID + `"}`},
		{"neither", `{"connection_id":"` + testID + `"}`},
		{"trailing object", `{` + base + `}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeSSHExecute([]byte(tc.raw), testLimits()); err == nil {
				t.Fatal("accepted invalid wire input")
			}
		})
	}
	limits := testLimits()
	limits.MaxArgumentBytes = 64
	if _, err := DecodeSSHExecute([]byte(`{`+base+`,"ignored":"`+strings.Repeat("a", 80)+`"}`), limits); err == nil {
		t.Fatal("whole argument ceiling ignored")
	}
}

func TestSSHExecutePreservesCommandAndOptions(t *testing.T) {
	raw := []byte(`{"connection_id":"` + testID + `","command":"  printf 'hi'\n","use_login_shell":true,"enable_pty":false,"pty_cols":0,"pty_rows":2147483647}`)
	req, err := DecodeSSHExecute(raw, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if req.Command == nil || *req.Command != "  printf 'hi'\n" || !req.Options.UseLoginShell || req.Options.EnablePTY || req.Options.PTYCols != 80 || req.Options.PTYRows != 2147483647 {
		t.Fatalf("command/options lost: %#v", req.Options)
	}
	if err := ValidateSSHExecute(req, testLimits()); err != nil {
		t.Fatal(err)
	}
}

func TestSSHExecuteStagedAndDirectBounds(t *testing.T) {
	req, err := DecodeSSHExecute([]byte(`{"connection_id":"`+testID+`","upload_id":"`+testID+`","use_login_shell":false,"enable_pty":true,"pty_cols":2147483647,"pty_rows":0}`), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if req.Command != nil || req.UploadID == nil || req.Options.UseLoginShell || !req.Options.EnablePTY || req.Options.PTYCols != 2147483647 || req.Options.PTYRows != 24 {
		t.Fatal("staged command options lost")
	}
	if err = ValidateSSHExecute(req, testLimits()); err != nil {
		t.Fatal(err)
	}
	command := "echo hi"
	zero := int32(0)
	for _, r := range []SSHExecute{
		{ConnectionID: testID, Command: &command, Options: ExecuteOptions{PTYCols: -1}},
		{ConnectionID: testID, Command: &command, Options: ExecuteOptions{TimeoutSeconds: &zero}},
		{ConnectionID: testID, Command: &command, UploadID: req.UploadID},
	} {
		if err = ValidateSSHExecute(r, testLimits()); err == nil {
			t.Fatal("invalid direct call accepted")
		}
	}
	limits := testLimits()
	limits.SSH.CommandTimeoutMax = 10 * time.Second
	if _, err = DecodeSSHExecute([]byte(`{"connection_id":"`+testID+`","command":"x"}`), limits); err == nil {
		t.Fatal("invalid default policy accepted")
	}
	limits = testLimits()
	limits.SSH.CommandTimeout = 3_000_000_000 * time.Second
	limits.SSH.CommandTimeoutMax = 3_000_000_000 * time.Second
	if _, err = DecodeSSHExecute([]byte(`{"connection_id":"`+testID+`","command":"x"}`), limits); err == nil {
		t.Fatal("timeout policy overflowed int32 seconds")
	}
}

func TestStrictUnicodeAndBoundedIntegerParsing(t *testing.T) {
	for _, value := range []string{`"\ud800"`, `"\udc00"`, `"\ud800x"`, `"\ud800\u0000"`, string([]byte{'"', 0xff, '"'})} {
		raw := []byte(`{"connection_id":"` + testID + `","command":` + value + `}`)
		if _, err := DecodeSSHExecute(raw, testLimits()); err == nil {
			t.Fatal("invalid unicode accepted")
		}
	}
	for _, value := range []string{`"\ud83d\ude00"`, `"\\ud800"`} {
		raw := []byte(`{"connection_id":"` + testID + `","command":` + value + `}`)
		if _, err := DecodeSSHExecute(raw, testLimits()); err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzDecodeSSHExecute(f *testing.F) {
	for _, s := range []string{`{"connection_id":"` + testID + `","command":"echo hi"}`, `{"command":null}`, `{"command":"a","command":"b"}`, `{}`, `[]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		req, err := DecodeSSHExecute([]byte(s), testLimits())
		if err == nil {
			if err := ValidateSSHExecute(req, testLimits()); err != nil {
				t.Fatalf("decoded/direct mismatch: %v", err)
			}
		}
	})
}

func TestArgumentCeilingExactWireBoundary(t *testing.T) {
	raw := []byte(`{"connection_id":"` + testID + `","command":"x"}`)
	limits := testLimits()
	limits.MaxArgumentBytes = int64(len(raw))
	if _, err := DecodeSSHExecute(raw, limits); err != nil {
		t.Fatalf("exact wire ceiling rejected: %v", err)
	}
	if _, err := DecodeSSHExecute(append(raw, ' '), limits); err == nil {
		t.Fatal("wire ceiling plus one accepted")
	}
}

func TestArgumentCeilingEquivalentEncoding(t *testing.T) {
	for _, fields := range []string{`,"command":"<>&\u0000"`, `,"command":"x","pty_cols":1e9`} {
		// The control character uses its required JSON escape; HTML punctuation
		// remains literal and an integer may use a compact exponent spelling.
		raw := []byte(`{"connection_id":"` + testID + `"` + fields + `}`)
		limits := testLimits()
		limits.MaxArgumentBytes = int64(len(raw))
		req, err := DecodeSSHExecute(raw, limits)
		if err != nil {
			t.Errorf("exact equivalent encoding rejected: %s: %v", raw, err)
			continue
		}
		if err := ValidateSSHExecute(req, limits); err != nil {
			t.Errorf("direct parity: %v", err)
		}
		if _, err := DecodeSSHExecute(append(raw, ' '), limits); err == nil {
			t.Error("raw byte ceiling plus one accepted")
		}
	}
}

func TestCommandWhitespaceIsPreserved(t *testing.T) {
	raw := []byte(`{"connection_id":"` + testID + `","command":"  \n\t"}`)
	req, err := DecodeSSHExecute(raw, testLimits())
	if err != nil || req.Command == nil || *req.Command != "  \n\t" {
		t.Fatalf("nonempty command bytes changed/rejected: %v", err)
	}
	rdp, err := DecodeRDP("rdp_shell", rdpRaw(`,"command":"  \n\t"`), testLimits())
	if err != nil {
		t.Fatal(err)
	}
	args, ok := rdp.Arguments.(ShellArgs)
	if !ok || args.Command != "  \n\t" {
		t.Fatal("shell command bytes changed")
	}
}
