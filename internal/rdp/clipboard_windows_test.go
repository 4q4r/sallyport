//go:build windows

package rdp

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests exercise the real Win32 clipboard, not a fake. They must run in
// an interactive Windows session (session 1 in the R3 VM): a session-0 service
// has no clipboard and every assertion below would fail. The tests share the
// process-wide clipboard, so they are intentionally serial (no t.Parallel).
//
// Every value is unique per run so a stale clipboard entry cannot satisfy an
// assertion: a value that was never written by this run cannot be read back.

var clipboardTestSequence atomic.Uint64

// clipboardUniqueValue returns a value that is unique to this test run.
func clipboardUniqueValue(prefix string) string {
	return fmt.Sprintf("%s-%d-%d-%d", prefix, time.Now().UnixNano(), os.Getpid(), clipboardTestSequence.Add(1))
}

// clipboardMismatch describes where got differs from want without dumping a
// multi-megabyte payload into the failure message.
func clipboardMismatch(want, got string) string {
	wantRunes, gotRunes := []rune(want), []rune(got)
	diff := 0
	for diff < len(wantRunes) && diff < len(gotRunes) && wantRunes[diff] == gotRunes[diff] {
		diff++
	}
	lo := max(0, diff-10)
	window := func(runes []rune) string {
		hi := min(len(runes), diff+20)
		return string(runes[lo:hi])
	}
	return fmt.Sprintf("want %d runes, got %d runes, first difference at rune %d: want[%d:]=%q got[%d:]=%q",
		len(wantRunes), len(gotRunes), diff, lo, window(wantRunes), lo, window(gotRunes))
}

func requireClipboardRoundTrip(t *testing.T, value string) {
	t.Helper()
	if err := setClipboard(value); err != nil {
		t.Fatalf("setClipboard: %v", err)
	}
	got, err := getClipboard()
	if err != nil {
		t.Fatalf("getClipboard: %v", err)
	}
	if got != value {
		t.Fatalf("clipboard round-trip mismatch: %s", clipboardMismatch(value, got))
	}
}

// runClipboardPowerShell runs Windows PowerShell 5.1 in the current interactive
// session and returns its stdout. Each child gets a real two-minute deadline:
// a non-zero exit or a deadline expiry fails the test with the captured stdout
// and stderr, and a hung child is killed instead of waiting for -test.timeout.
func runClipboardPowerShell(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			t.Fatalf("powershell exceeded the 2m command deadline: %v\nstdout: %q\nstderr: %q", err, stdout.String(), stderr.String())
		}
		t.Fatalf("powershell failed: %v\nstdout: %q\nstderr: %q", err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// TestClipboardSetGetRoundTrip covers the basic in-process path, including
// non-BMP text that exercises UTF-16 surrogate pairs.
func TestClipboardSetGetRoundTrip(t *testing.T) {
	value := clipboardUniqueValue("r3b-roundtrip") + " — Sallyport тест ✓ 😀"
	requireClipboardRoundTrip(t, value)
}

// TestClipboardEmptyRoundTrip proves an empty string replaces previously known
// content and round-trips as an empty string. The sentinel step rules out a
// false positive where the clipboard was already empty and the write silently
// did nothing.
func TestClipboardEmptyRoundTrip(t *testing.T) {
	sentinel := clipboardUniqueValue("r3b-empty-sentinel")
	requireClipboardRoundTrip(t, sentinel)

	if err := setClipboard(""); err != nil {
		t.Fatalf("setClipboard(empty): %v", err)
	}
	got, err := getClipboard()
	if err != nil {
		t.Fatalf("getClipboard after empty set: %v", err)
	}
	if got != "" {
		t.Fatalf("empty clipboard round-trip mismatch: %s", clipboardMismatch("", got))
	}
}

// TestClipboardLargePayloadRoundTrip stores at least 1 MiB of known text and
// requires exact equality. A truncated or partial read cannot pass because the
// content is generated deterministically and the complete length is asserted.
func TestClipboardLargePayloadRoundTrip(t *testing.T) {
	const minimumSize = 1 << 20 // 1 MiB

	var builder strings.Builder
	builder.WriteString(clipboardUniqueValue("r3b-large") + ":")
	const unit = "sallyport-r3b-0123456789abcdef"
	for builder.Len() < minimumSize {
		builder.WriteString(unit)
	}
	value := builder.String()
	if len(value) < minimumSize {
		t.Fatalf("test payload is %d bytes, want at least %d", len(value), minimumSize)
	}
	requireClipboardRoundTrip(t, value)
}

// TestClipboardCrossProcessRead writes with this process's setClipboard and
// reads through a separate PowerShell process, encoding the child's view as
// base64 so the comparison is byte-exact even for newlines or non-ASCII text.
func TestClipboardCrossProcessRead(t *testing.T) {
	value := clipboardUniqueValue("r3b-cross-read")

	// Seed a different value first: if setClipboard silently did nothing, the
	// child would read the sentinel instead of value and the test would fail.
	requireClipboardRoundTrip(t, clipboardUniqueValue("r3b-cross-read-sentinel"))
	if err := setClipboard(value); err != nil {
		t.Fatalf("setClipboard: %v", err)
	}

	// Get-Clipboard -Raw is documented for Windows PowerShell 5.1 and returns
	// the whole clipboard as one string; base64 removes stdout newline ambiguity.
	output := runClipboardPowerShell(t, `$t = Get-Clipboard -Raw; if ($null -eq $t) { exit 41 }; [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))`)
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(output))
	if err != nil {
		t.Fatalf("decoding child clipboard output %q: %v", strings.TrimSpace(output), err)
	}
	if string(decoded) != value {
		t.Fatalf("cross-process read mismatch: %s", clipboardMismatch(value, string(decoded)))
	}
}

// TestClipboardCrossProcessWrite is the PR #1 HGLOBAL ownership path: a child
// PowerShell process places the text on the clipboard, and this process reads
// the block allocated by that other process through ReadProcessMemory.
func TestClipboardCrossProcessWrite(t *testing.T) {
	value := clipboardUniqueValue("r3b-cross-write")

	// Seed a different value first: if the child's Set-Clipboard did nothing,
	// getClipboard would return the sentinel and this assertion would fail.
	requireClipboardRoundTrip(t, clipboardUniqueValue("r3b-cross-write-sentinel"))

	// The child verifies its own write before exiting, so a successful exit
	// means Set-Clipboard really placed value on the clipboard.
	script := fmt.Sprintf(`$value = '%s'; Set-Clipboard -Value $value; $readback = Get-Clipboard -Raw; if ($null -eq $readback) { exit 41 }; if ($readback -cne $value) { exit 42 }`, value)
	runClipboardPowerShell(t, script)

	got, err := getClipboard()
	if err != nil {
		t.Fatalf("getClipboard after cross-process write: %v", err)
	}
	if got != value {
		t.Fatalf("cross-process write mismatch: %s", clipboardMismatch(value, got))
	}
}
