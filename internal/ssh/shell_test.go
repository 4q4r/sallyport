package ssh

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/toolargs"
)

// collectScanner drives one marker scanner and returns emitted payload and
// marker codes in order.
func collectScanner(t *testing.T, token string, feeds ...[]byte) ([]byte, []int) {
	t.Helper()
	var emitted bytes.Buffer
	var codes []int
	scanner := &markerScanner{}
	for _, feed := range feeds {
		if err := scanner.feed(feed, token, func(payload []byte) error {
			emitted.Write(payload)
			return nil
		}, func(code int) {
			codes = append(codes, code)
		}); err != nil {
			t.Fatalf("feed: %v", err)
		}
	}
	// Undecided tail bytes are still held by the bounded carry; a complete
	// stream is the emitted prefix plus that carry.
	return append(emitted.Bytes(), scanner.carry...), codes
}

func TestMarkerScannerSeparatesExactPayloadAndMarkers(t *testing.T) {
	token := markerToken("0123456789abcdef0123456789abcdef")
	stream := []byte("before\x00" + token + ":7\nafter-no-newline")
	payload, codes := collectScanner(t, token, stream)
	if string(payload) != "before\x00after-no-newline" {
		t.Fatalf("payload = %q", payload)
	}
	if len(codes) != 1 || codes[0] != 7 {
		t.Fatalf("codes = %v", codes)
	}
}

func TestMarkerScannerHandlesTokenSplitAcrossReads(t *testing.T) {
	token := markerToken("00112233445566778899aabbccddeeff") // ggignore
	stream := []byte("prefix-" + token + ":0\nsuffix")
	cut := len(stream) / 2
	payload, codes := collectScanner(t, token, stream[:cut], stream[cut:])
	if string(payload) != "prefix-suffix" {
		t.Fatalf("payload = %q", payload)
	}
	if len(codes) != 1 || codes[0] != 0 {
		t.Fatalf("codes = %v", codes)
	}
}

// TestMarkerScannerAcceptsPTYCarriageReturn pins the PTY framing: the
// terminal's ONLCR turns the marker's own terminating newline into CRLF, so
// the exit-status digits are followed by "\r\n". The carriage return belongs
// to the marker and is consumed with it; every other byte must stay exact.
func TestMarkerScannerAcceptsPTYCarriageReturn(t *testing.T) {
	token := markerToken("0123456789abcdef0123456789abcdef")
	cases := []struct {
		name   string
		stream string
		want   string
		code   int
	}{
		{
			name:   "lf-stream-unchanged",
			stream: "before\r\n" + token + ":7\nafter\r\n",
			want:   "before\r\nafter\r\n",
			code:   7,
		},
		{
			name:   "crlf-in-one-write",
			stream: "before\r\n" + token + ":7\r\nafter\r\n",
			want:   "before\r\nafter\r\n",
			code:   7,
		},
		{
			name:   "crlf-marker-only",
			stream: token + ":0\r\n",
			want:   "",
			code:   0,
		},
		{
			name:   "crlf-max-code",
			stream: token + ":0000001234567890\r\n",
			want:   "",
			code:   1234567890,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			payload, codes := collectScanner(t, token, []byte(testCase.stream))
			if string(payload) != testCase.want {
				t.Fatalf("payload = %q, want %q", payload, testCase.want)
			}
			if len(codes) != 1 || codes[0] != testCase.code {
				t.Fatalf("codes = %v, want [%d]", codes, testCase.code)
			}
		})
	}
}

// TestMarkerScannerAcceptsCRLFSplitAcrossWrites proves the CRLF marker may
// arrive split anywhere, including the token|colon, digit|CR and CR|LF
// boundaries and one byte per feed, exactly as a network read may deliver it.
func TestMarkerScannerAcceptsCRLFSplitAcrossWrites(t *testing.T) {
	token := markerToken("fedcba9876543210fedcba9876543210") // ggignore
	stream := []byte("alpha\r\n" + token + ":17\r\nomega\r\n")
	payloads := []byte("alpha\r\nomega\r\n")
	for cut := 0; cut <= len(stream); cut++ {
		cut := cut
		t.Run(fmt.Sprintf("cut-%d", cut), func(t *testing.T) {
			payload, codes := collectScanner(t, token, stream[:cut], stream[cut:])
			if !bytes.Equal(payload, payloads) {
				t.Fatalf("payload = %q, want %q", payload, payloads)
			}
			if len(codes) != 1 || codes[0] != 17 {
				t.Fatalf("codes = %v, want [17]", codes)
			}
		})
	}
	named := map[string]int{
		"token|colon": len("alpha\r\n" + token),
		"digit|cr":    len("alpha\r\n" + token + ":17"),
		"cr|lf":       len("alpha\r\n" + token + ":17\r"),
	}
	for name, cut := range named {
		t.Run(name, func(t *testing.T) {
			payload, codes := collectScanner(t, token, stream[:cut], stream[cut:])
			if !bytes.Equal(payload, payloads) {
				t.Fatalf("payload = %q, want %q", payload, payloads)
			}
			if len(codes) != 1 || codes[0] != 17 {
				t.Fatalf("codes = %v, want [17]", codes)
			}
		})
	}
	t.Run("max-code-cr|lf", func(t *testing.T) {
		maxToken := markerToken("99999999999999999999999999999999") // ggignore
		maxStream := []byte(maxToken + ":0000001234567890\r\n")
		// The carriage return is the last undecided byte before the newline:
		// the bounded carry must keep it while the LF is still missing.
		payload, codes := collectScanner(t, maxToken, maxStream[:len(maxToken)+18], maxStream[len(maxToken)+18:])
		if len(payload) != 0 {
			t.Fatalf("payload = %q, want empty", payload)
		}
		if len(codes) != 1 || codes[0] != 1234567890 {
			t.Fatalf("codes = %v, want [0000001234567890]", codes)
		}
	})
	t.Run("one-byte-per-feed", func(t *testing.T) {
		feeds := make([][]byte, 0, len(stream))
		for index := range stream {
			feeds = append(feeds, stream[index:index+1])
		}
		payload, codes := collectScanner(t, token, feeds...)
		if !bytes.Equal(payload, payloads) {
			t.Fatalf("payload = %q, want %q", payload, payloads)
		}
		if len(codes) != 1 || codes[0] != 17 {
			t.Fatalf("codes = %v, want [17]", codes)
		}
	})
}

// TestMarkerScannerAcceptsReadyAndStreamMarkersOnPTY exercises the exact
// marker lines the production code emits on a PTY: the ready handshake marker
// from startShell and one completion marker per stream from commandEpilogue.
// Each pump owns its own scanner, so stdout and stderr are driven separately.
func TestMarkerScannerAcceptsReadyAndStreamMarkersOnPTY(t *testing.T) {
	readyToken := markerToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	commandToken := markerToken("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") // ggignore
	// markerPrintf prints "<token>:<code>\n"; the PTY rewrites that newline.
	if payload, codes := collectScanner(t, readyToken, []byte(readyToken+":0\r\n")); len(payload) != 0 || len(codes) != 1 || codes[0] != 0 {
		t.Fatalf("ready marker on a PTY: payload %q codes %v, want empty and [0]", payload, codes)
	}
	stdoutPayload, stdoutCodes := collectScanner(t, commandToken, []byte("out\r\n"+commandToken+":3\r\n"))
	stderrPayload, stderrCodes := collectScanner(t, commandToken, []byte("err\r\n"+commandToken+":5\r\n"))
	if string(stdoutPayload) != "out\r\n" || len(stdoutCodes) != 1 || stdoutCodes[0] != 3 {
		t.Fatalf("stdout stream on a PTY: payload %q codes %v, want %q and [3]", stdoutPayload, stdoutCodes, "out\r\n")
	}
	if string(stderrPayload) != "err\r\n" || len(stderrCodes) != 1 || stderrCodes[0] != 5 {
		t.Fatalf("stderr stream on a PTY: payload %q codes %v, want %q and [5]", stderrPayload, stderrCodes, "err\r\n")
	}
}

// TestMarkerScannerKeepsCRLFPayloadExact proves the optional carriage return
// is consumed only as part of a recognized marker: payload lines that also end
// in CRLF are emitted byte for byte on both sides of the marker.
func TestMarkerScannerKeepsCRLFPayloadExact(t *testing.T) {
	token := markerToken("cccccccccccccccccccccccccccccccc")
	stream := []byte("one\r\ntwo\r\n" + token + ":42\r\nthree\r\nfour\r\n")
	payload, codes := collectScanner(t, token, stream)
	if string(payload) != "one\r\ntwo\r\nthree\r\nfour\r\n" {
		t.Fatalf("payload = %q", payload)
	}
	if len(codes) != 1 || codes[0] != 42 {
		t.Fatalf("codes = %v, want [42]", codes)
	}
}

// TestMarkerScannerEmitsTokenPrefixWithoutMarker proves a payload chunk that
// carries the marker prefix, or the full token without the colon, is emitted
// as payload instead of being mistaken for a marker.
func TestMarkerScannerEmitsTokenPrefixWithoutMarker(t *testing.T) {
	token := markerToken("dddddddddddddddddddddddddddddddd")
	stream := []byte("A" + markerPrefix + "ordinary\r\nB" + token + "X\r\nC")
	payload, codes := collectScanner(t, token, stream[:7], stream[7:])
	if !bytes.Equal(payload, stream) {
		t.Fatalf("payload = %q, want %q", payload, stream)
	}
	if len(codes) != 0 {
		t.Fatalf("codes = %v, want none", codes)
	}
}

// TestMarkerScannerEmitsOverlongNonDecimalTail proves an arbitrarily long
// non-marker tail after the token is emitted as payload under the bounded
// carry instead of being buffered forever.
func TestMarkerScannerEmitsOverlongNonDecimalTail(t *testing.T) {
	token := markerToken("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
	stream := []byte(token + ":" + strings.Repeat("x", 4096))
	scanner := &markerScanner{}
	var emitted bytes.Buffer
	if err := scanner.feed(stream, token, func(payload []byte) error {
		emitted.Write(payload)
		return nil
	}, func(int) {
		t.Fatal("non-decimal tail was accepted as a marker")
	}); err != nil {
		t.Fatalf("feed: %v", err)
	}
	if len(scanner.carry) >= len(token) {
		t.Fatalf("undecided carry = %d bytes, want < %d", len(scanner.carry), len(token))
	}
	if got := append(emitted.Bytes(), scanner.carry...); !bytes.Equal(got, stream) {
		t.Fatalf("payload = %d bytes, want %d", len(got), len(stream))
	}
}

// TestShellInitSuppressesHistoryBeforeAnyCommand pins the exact startup input
// a new shell receives. The history assignment must come first so it takes
// effect before any later command can be recorded, and the ready marker must
// stay last so the handshake still parses. An automation shell that records
// history can make bash trim and permanently drop the operator's own history,
// so suppression is a safety property, not a preference.
func TestShellInitSuppressesHistoryBeforeAnyCommand(t *testing.T) {
	token := markerToken("0123456789abcdef0123456789abcdef")
	want := "HISTFILE=/dev/null; export HISTFILE 2>/dev/null || true\n" +
		"set +o history 2>/dev/null || true\n" +
		"stty -echo >/dev/null 2>&1 || true\n" +
		"export PS1='' 2>/dev/null || true\n" +
		"unset PROMPT_COMMAND 2>/dev/null || true\n" +
		"set +o vi 2>/dev/null || true\n" +
		markerPrintf(token, "0", "") + "\n"
	if got := shellInit(token); got != want {
		t.Fatalf("shell init = %q, want %q", got, want)
	}
	lines := strings.Split(strings.TrimSuffix(want, "\n"), "\n")
	if lines[0] != "HISTFILE=/dev/null; export HISTFILE 2>/dev/null || true" {
		t.Fatalf("first init line = %q, want the HISTFILE assignment", lines[0])
	}
	if lines[1] != "set +o history 2>/dev/null || true" {
		t.Fatalf("second init line = %q, want set +o history", lines[1])
	}
	for index, line := range lines {
		if strings.Contains(line, "HISTFILE") && index != 0 {
			t.Fatalf("HISTFILE assignment appears at line %d, want only the first line", index+1)
		}
		if strings.Contains(line, "set +o history") && index != 1 {
			t.Fatalf("history suppression appears at line %d, want the second line", index+1)
		}
	}
	if !strings.HasSuffix(want, markerPrintf(token, "0", "")+"\n") {
		t.Fatal("the ready-marker print must be the last init line")
	}
}

// TestShellInitIsSentToFixture proves the fixture observes exactly the pinned
// startup block, so the unit pin above cannot drift from what startShell writes.
func TestShellInitIsSentToFixture(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	job := f.execute("pwd", toolargs.ExecuteOptions{})
	if done := f.waitTerminal(job.ID); done.State != "completed" {
		t.Fatalf("pwd state = %q fault=%+v", done.State, done.Fault)
	}
	stats := f.server.stats()
	want := shellInitLines()
	if len(stats.Init) != len(want) {
		t.Fatalf("fixture saw %d init lines, want %d: %q", len(stats.Init), len(want), stats.Init)
	}
	for index := range want {
		if stats.Init[index] != want[index] {
			t.Fatalf("init line %d = %q, want %q", index+1, stats.Init[index], want[index])
		}
	}
}

func TestMarkerScannerRejectsForgedMarkers(t *testing.T) {
	token := markerToken("ffeeddccbbaa99887766554433221100") // ggignore
	cases := []struct {
		name   string
		stream string
		want   string
	}{
		{
			name:   "token-without-colon",
			stream: "a" + token + "Xb",
			want:   "a" + token + "Xb",
		},
		{
			name:   "non-decimal-code",
			stream: "a" + token + ":12x\nb",
			want:   "a" + token + ":12x\nb",
		},
		{
			name:   "code-too-long",
			stream: "a" + token + ":12345678901234567\nb",
			want:   "a" + token + ":12345678901234567\nb",
		},
		{
			name:   "marker-at-start",
			stream: token + ":9\n",
			want:   "",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			payload, codes := collectScanner(t, token, []byte(testCase.stream))
			if string(payload) != testCase.want {
				t.Fatalf("payload = %q, want %q", payload, testCase.want)
			}
			wantCodes := 0
			if testCase.name == "marker-at-start" {
				wantCodes = 1
			}
			if len(codes) != wantCodes {
				t.Fatalf("codes = %v, want %d", codes, wantCodes)
			}
		})
	}
}

func TestMarkerScannerCarryIsBounded(t *testing.T) {
	token := markerToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	scanner := &markerScanner{}
	feed := bytes.Repeat([]byte("x"), 64<<10)
	if err := scanner.feed(feed, token, func([]byte) error { return nil }, func(int) {}); err != nil {
		t.Fatalf("feed: %v", err)
	}
	if len(scanner.carry) >= len(token) {
		t.Fatalf("undecided carry = %d bytes, want < %d", len(scanner.carry), len(token))
	}
}

func TestPrefixRejecterDetectsAcrossChunkBoundaries(t *testing.T) {
	rejecter := &prefixRejecter{prefix: []byte(markerPrefix)}
	if rejecter.contains([]byte("safe " + markerPrefix[:5])) {
		t.Fatal("false positive on a partial prefix")
	}
	if !rejecter.contains([]byte(markerPrefix[5:] + "rest")) {
		t.Fatal("prefix split across chunks was not detected")
	}
	clean := &prefixRejecter{prefix: []byte(markerPrefix)}
	for _, chunk := range [][]byte{[]byte("abc"), []byte("def"), []byte("__SALLYPOR"), []byte("T_ssh")} {
		if clean.contains(chunk) {
			t.Fatal("clean stream flagged as injection")
		}
	}
}

func TestSingleQuoteWriterEscapesExactly(t *testing.T) {
	var target bytes.Buffer
	writer := singleQuoteWriter{target: &target}
	input := []byte("echo 'one' \"two\" 'three'")
	n, err := writer.Write(input)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if n != len(input) {
		t.Fatalf("written = %d, want %d", n, len(input))
	}
	want := `echo '\''one'\'' "two" '\''three'\''`
	if target.String() != want {
		t.Fatalf("escaped = %q, want %q", target.String(), want)
	}
}

func TestCommandFramingKeepsTokenOutOfOneLine(t *testing.T) {
	token := markerToken("0123456789abcdef0123456789abcdef")
	epilogue := commandEpilogue(token, false)
	if strings.Contains(epilogue, token) {
		t.Fatal("epilogue contains the full marker token on one line")
	}
	if !strings.Contains(epilogue, markerPrefix) {
		t.Fatal("epilogue is missing the marker prefix half")
	}
	if !strings.Contains(epilogue, token[len(markerPrefix):]) {
		t.Fatal("epilogue is missing the marker suffix half")
	}
	if strings.Contains(commandPrologue(true), "\n}") {
		t.Fatal("login prologue closes before the body")
	}
	if got := commandPrologue(false); got != "{\n" {
		t.Fatalf("plain prologue = %q", got)
	}
	if got := commandPrologue(true); got != "{\nbash -l -c '" {
		t.Fatalf("login prologue = %q", got)
	}
}

// FuzzMarkerScanner asserts the stream splitter can never lose or invent
// payload bytes for marker-free data and never panics on adversarial framing.
func FuzzMarkerScanner(f *testing.F) {
	f.Add([]byte("hello"))
	f.Add([]byte("alpha" + markerPrefix + ":0\nomega"))
	f.Add([]byte(markerPrefix + "deadbeef__:12\n"))
	f.Add([]byte("\x00\xff\n\n"))
	token := markerToken("f0e1d2c3b4a5968778695a4b3c2d1e0f") // ggignore
	f.Fuzz(func(t *testing.T, data []byte) {
		var emitted bytes.Buffer
		var codes []int
		scanner := &markerScanner{}
		if err := scanner.feed(data, token, func(payload []byte) error {
			emitted.Write(payload)
			return nil
		}, func(code int) { codes = append(codes, code) }); err != nil {
			t.Fatalf("feed: %v", err)
		}
		if !bytes.Equal(append(append([]byte(nil), emitted.Bytes()...), scanner.carry...), data) {
			t.Fatalf("marker-free scan lost or reordered bytes: emitted=%d carry=%d want=%d", emitted.Len(), len(scanner.carry), len(data))
		}
		if !bytes.Contains(data, []byte(token)) {
			// Feeding the marker flushes the bounded carry: every byte before
			// the marker must be emitted verbatim exactly once.
			if err := scanner.feed([]byte(token+":0\n"), token, func(payload []byte) error {
				emitted.Write(payload)
				return nil
			}, func(code int) { codes = append(codes, code) }); err != nil {
				t.Fatalf("flush feed: %v", err)
			}
			if !bytes.Equal(emitted.Bytes(), data) {
				t.Fatalf("marker-free payload changed: got %d bytes want %d", emitted.Len(), len(data))
			}
			if len(codes) != 1 || codes[0] != 0 {
				t.Fatalf("codes = %v", codes)
			}
		}
	})
}

// FuzzKnownHostMatches asserts the pattern matcher never panics and keeps the
// documented negation and case-folding rules under arbitrary input.
func FuzzKnownHostMatches(f *testing.F) {
	f.Add("*.example.test", "api.example.test")
	f.Add("!bad.example.test", "bad.example.test")
	f.Add("|1|c2FsdA==|AAAA", "host")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, pattern, host string) {
		got := knownHostMatches(pattern, host)
		if !got {
			return
		}
		for _, candidate := range strings.Split(pattern, ",") {
			if strings.HasPrefix(candidate, "!") && knownHostMatches(candidate[1:], host) {
				t.Fatalf("negated pattern %q matched %q positively", candidate, host)
			}
		}
		if !strings.Contains(pattern, "|1|") && knownHostMatches(pattern, strings.ToUpper(host)) != got {
			t.Fatalf("case sensitivity drift for %q / %q", pattern, host)
		}
	})
}

// FuzzVettedAddress asserts only permitted resolved answers can become the
// dialed address, mixed answers always fail closed, and no zone survives
// vetting or hides an unspecified address.
func FuzzVettedAddress(f *testing.F) {
	f.Add("192.0.2.10", "192.0.2.10", "198.51.100.7")
	f.Add("::ffff:192.0.2.10", "192.0.2.10", "")
	f.Add("::ffff:0.0.0.0", "0.0.0.0", "")
	f.Add("::ffff:0.0.0.0%eth0", "0.0.0.0", "")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, rawResolved, rawAllowed, rawMixed string) {
		resolved := parseAddrList(rawResolved, rawMixed)
		allowed := parseAddrList(rawAllowed)
		chosen, err := vettedAddress(resolved, allowed)
		if err != nil {
			return
		}
		if chosen.Zone() != "" {
			t.Fatalf("chose zoned address %s", chosen)
		}
		chosenPermitted := false
		for _, allowedAddr := range allowed {
			allowedAddr = allowedAddr.WithZone("")
			if !allowedAddr.IsValid() {
				continue
			}
			if allowedAddr.Unmap() == chosen {
				chosenPermitted = true
				break
			}
		}
		if !chosenPermitted {
			t.Fatalf("chose %s, which no allowed entry permits", chosen)
		}
		for _, candidate := range resolved {
			// The selector strips zones before its validity checks, so
			// mirror that boundary here.
			candidate = candidate.WithZone("")
			if !candidate.IsValid() {
				continue
			}
			// Judge the unmapped form independently of the selector's
			// check order: an address that is unspecified after unmapping
			// must never be dialed.
			unmapped := candidate.Unmap()
			if unmapped.IsUnspecified() {
				if chosen == unmapped {
					t.Fatalf("dialed unspecified candidate %s", candidate)
				}
				continue
			}
			permitted := false
			for _, allowedAddr := range allowed {
				allowedAddr = allowedAddr.WithZone("")
				if !allowedAddr.IsValid() {
					continue
				}
				if unmapped == allowedAddr.Unmap() {
					permitted = true
					break
				}
			}
			if !permitted {
				t.Fatalf("chose %s from unpermitted answer set", chosen)
			}
		}
	})
}

func parseAddrList(values ...string) []netip.Addr {
	var out []netip.Addr
	for _, value := range values {
		if value == "" {
			continue
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			continue
		}
		out = append(out, addr)
	}
	return out
}

// FuzzLoginEscaping asserts a streamed login body round-trips through the
// remote unescape exactly, for every chunking that preserves bytes.
func FuzzLoginEscaping(f *testing.F) {
	f.Add("plain")
	f.Add("it's")
	f.Add("''''")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			return
		}
		var target bytes.Buffer
		if _, err := (singleQuoteWriter{target: &target}).Write([]byte(data)); err != nil {
			t.Fatalf("write: %v", err)
		}
		decoded := strings.ReplaceAll(target.String(), `'\''`, `'`)
		if decoded != data {
			t.Fatalf("login escaping round trip = %q, want %q", decoded, data)
		}
	})
}
