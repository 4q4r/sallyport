package ssh

import (
	"bytes"
	"testing"

	"github.com/4q4r/sallyport/internal/toolargs"
)

// TestNonPTYStreamsStaySeparateAndByteExact proves that the PTY completion
// reading never leaks into pipe sessions: stdout and stderr remain independent
// byte-exact blocks, including NUL and invalid UTF-8 bytes, and payload bytes
// are never duplicated into the other stream.
func TestNonPTYStreamsStaySeparateAndByteExact(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()

	job := f.execute("emit-both 4100ff 4200fe", toolargs.ExecuteOptions{})
	done := f.waitTerminal(job.ID)
	if done.State != "completed" {
		t.Fatalf("emit-both state = %q fault=%+v, want completed", done.State, done.Fault)
	}
	writer := f.outs.lastWriter()
	if got, want := writer.block(0), []byte{0x41, 0x00, 0xff}; !bytes.Equal(got, want) {
		t.Fatalf("stdout block = %q, want %q", got, want)
	}
	if got, want := writer.block(1), []byte{0x42, 0x00, 0xfe}; !bytes.Equal(got, want) {
		t.Fatalf("stderr block = %q, want %q", got, want)
	}

	// The completion-fix review's literal parity bytes: control bytes on
	// stdout and invalid UTF-8 on stderr must cross unchanged and never
	// swap streams now that PTY completion reads the merged stream.
	job = f.execute("emit-both 010203 455252ff", toolargs.ExecuteOptions{})
	done = f.waitTerminal(job.ID)
	if done.State != "completed" {
		t.Fatalf("literal parity state = %q fault=%+v, want completed", done.State, done.Fault)
	}
	writer = f.outs.lastWriter()
	if got, want := writer.block(0), []byte{0x01, 0x02, 0x03}; !bytes.Equal(got, want) {
		t.Fatalf("literal stdout block = %q, want %q", got, want)
	}
	if got, want := writer.block(1), []byte("ERR\xff"); !bytes.Equal(got, want) {
		t.Fatalf("literal stderr block = %q, want %q", got, want)
	}

	// A nonzero exit keeps the same separation: stdout is empty, stderr keeps
	// its exact bytes and the real status is reported.
	job = f.execute("emit-err 626164 7", toolargs.ExecuteOptions{})
	done = f.waitTerminal(job.ID)
	if done.State != "failed" {
		t.Fatalf("emit-err state = %q, want failed", done.State)
	}
	if done.ExitCode == nil || *done.ExitCode != 7 {
		t.Fatalf("emit-err exit code = %v, want 7", done.ExitCode)
	}
	writer = f.outs.lastWriter()
	if got := writer.block(0); len(got) != 0 {
		t.Fatalf("emit-err stdout block = %q, want empty", got)
	}
	if got := string(writer.block(1)); got != "bad" {
		t.Fatalf("emit-err stderr block = %q, want %q", got, "bad")
	}
}

// TestNonPTYMissingStderrMarkerStaysInterrupted uses the no-stderr-marker
// fixture to keep the pipe-session half of the completion contract: when the
// stderr marker never arrives, the stderr bytes are unobservable, so the job
// must not be reported completed even though the stdout marker did arrive.
func TestNonPTYMissingStderrMarkerStaysInterrupted(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()

	job := f.execute("no-stderr-marker", toolargs.ExecuteOptions{})
	done := f.waitTerminal(job.ID)
	if done.State != "interrupted" {
		t.Fatalf("missing stderr marker state = %q, want interrupted", done.State)
	}
	if done.Fault == nil || done.Fault.Code != "outcome_unknown" {
		t.Fatalf("missing stderr marker fault = %+v, want outcome_unknown", done.Fault)
	}
	writer := f.outs.lastWriter()
	if got := string(writer.block(0)); got != "partial\n" {
		t.Fatalf("stdout block = %q, want %q", got, "partial\n")
	}
	if got := writer.block(1); len(got) != 0 {
		t.Fatalf("stderr block = %q, want empty", got)
	}
}
