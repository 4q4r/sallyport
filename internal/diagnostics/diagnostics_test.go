package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func captureStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	buffer := &bytes.Buffer{}
	old := stderrSink
	stderrSink = buffer
	t.Cleanup(func() { stderrSink = old })
	return buffer
}

func captureFailures(t *testing.T) *bytes.Buffer {
	t.Helper()
	buffer := &bytes.Buffer{}
	old := failureSink
	failureSink = buffer
	t.Cleanup(func() { failureSink = old })
	return buffer
}

func TestNewLoggerValidation(t *testing.T) {
	dir := t.TempDir()
	cases := []Options{
		{Level: "verbose"},
		{Destination: "stdout"},
		{Destination: "file"},
		{Destination: "stderr", FilePath: filepath.Join(dir, "log")},
		{Destination: "file", FilePath: filepath.Join(dir, "log"), MaxFileBytes: -1},
		{Destination: "file", FilePath: "relative/log"},
	}
	for i, opts := range cases {
		if _, err := NewLogger(opts); err == nil {
			t.Fatalf("case %d (%+v) was accepted", i, opts)
		}
	}
}

func TestStderrLoggerWritesSafeJSON(t *testing.T) {
	buffer := captureStderr(t)
	logger, err := NewLogger(Options{Level: "info", Destination: "stderr"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	event := Event{
		Code:      "info.connect",
		Reference: "credential-1",
		TargetID:  contract.TargetID("target-1"),
		State:     contract.State("ready"),
		Bytes:     42,
		Duration:  1500 * time.Millisecond,
	}
	if err := logger.Record(context.Background(), event); err != nil {
		t.Fatalf("Record: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("lines = %d, output %q", len(lines), buffer.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded["code"] != "info.connect" || decoded["reference"] != "credential-1" ||
		decoded["target_id"] != "target-1" || decoded["state"] != "ready" {
		t.Fatalf("decoded = %+v", decoded)
	}
	if decoded["bytes"] != float64(42) || decoded["duration_ms"] != float64(1500) {
		t.Fatalf("numeric fields = %+v", decoded)
	}
}

func TestLevelFiltering(t *testing.T) {
	buffer := captureStderr(t)
	logger, err := NewLogger(Options{Level: "warn", Destination: "stderr"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	for _, code := range []string{"debug.x", "info.x"} {
		if err := logger.Record(context.Background(), Event{Code: code}); err != nil {
			t.Fatalf("filtered Record(%s): %v", code, err)
		}
	}
	if buffer.Len() != 0 {
		t.Fatalf("filtered events were written: %q", buffer.String())
	}
	for _, code := range []string{"warn.x", "error.x"} {
		if err := logger.Record(context.Background(), Event{Code: code}); err != nil {
			t.Fatalf("Record(%s): %v", code, err)
		}
	}
	if got := len(strings.Split(strings.TrimSpace(buffer.String()), "\n")); got != 2 {
		t.Fatalf("emitted lines = %d, want 2", got)
	}
}

func TestAttributesAreSanitized(t *testing.T) {
	buffer := captureStderr(t)
	logger, err := NewLogger(Options{Level: "debug", Destination: "stderr"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	event := Event{
		Code:      "info.\nconnect",
		Reference: "ref\r\nvalue",
		TargetID:  contract.TargetID("t\tid"),
		State:     contract.State("st\x00ate"),
	}
	if err := logger.Record(context.Background(), event); err != nil {
		t.Fatalf("Record: %v", err)
	}
	output := buffer.String()
	if strings.Count(output, "\n") != 1 {
		t.Fatalf("attribute injection produced extra lines: %q", output)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"code", "reference", "target_id", "state"} {
		value, _ := decoded[key].(string)
		if strings.ContainsAny(value, "\r\n\t\x00") {
			t.Fatalf("%s retained control characters: %q", key, value)
		}
	}
}

func TestFileLoggerCreatesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	logger, err := NewLogger(Options{Destination: "file", FilePath: path})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	if err := logger.Record(context.Background(), Event{Code: "info.started"}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("log mode = %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "info.started") {
		t.Fatalf("log contents = %q %v", data, err)
	}
}

func TestFileLoggerRotationStaysWithinBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotation.log")
	logger, err := NewLogger(Options{
		Destination:  "file",
		FilePath:     path,
		MaxFileBytes: 420,
		MaxFiles:     2,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := logger.Record(context.Background(), Event{
			Code:      "info.progress",
			Reference: strings.Repeat("r", 80),
			Bytes:     int64(i),
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
		if info, err := os.Stat(path); err == nil && info.Size() > 420 {
			t.Fatalf("active log grew beyond the bound: %d", info.Size())
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if name == "rotation.log" || name == "rotation.log.1" {
			count++
		}
		if name == "rotation.log.2" {
			t.Fatalf("rotation exceeded max_files: %s", name)
		}
	}
	if count == 0 {
		t.Fatal("no log files were retained")
	}
}

func TestRotationFailureIsObservableAndDoesNotSwitchDestination(t *testing.T) {
	stderr := captureStderr(t)
	failures := captureFailures(t)
	path := filepath.Join(t.TempDir(), "broken.log")
	oldRename := renameLogFile
	renameLogFile = func(string, string) error { return errors.New("rotation denied") }
	t.Cleanup(func() { renameLogFile = oldRename })

	logger, err := NewLogger(Options{
		Destination:  "file",
		FilePath:     path,
		MaxFileBytes: 200,
		MaxFiles:     2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	var recordErr error
	for i := 0; i < 4; i++ {
		recordErr = logger.Record(context.Background(), Event{
			Code:      "info.progress",
			Reference: strings.Repeat("x", 90),
		})
		if recordErr != nil {
			break
		}
	}
	if recordErr == nil {
		t.Fatal("rotation failure was not reported by Record")
	}
	if failures.Len() == 0 {
		t.Fatal("rotation failure produced no bounded stderr/process notice")
	}
	if stderr.Len() != 0 {
		t.Fatalf("file logging silently switched to stderr: %q", stderr.String())
	}
	if err := logger.Record(context.Background(), Event{Code: "info.after"}); err == nil {
		t.Fatal("broken logger accepted another event")
	}
}

func TestOversizeEventRejectedWithoutGrowth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bounded.log")
	logger, err := NewLogger(Options{Destination: "file", FilePath: path, MaxFileBytes: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	if err := logger.Record(context.Background(), Event{Code: "info.x", Reference: strings.Repeat("z", 200)}); err == nil {
		t.Fatal("oversize event accepted")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("oversize event grew the file to %d bytes", info.Size())
	}
}

func TestLogFilePathErrorsDoNotEchoPath(t *testing.T) {
	const sentinel = "SENTINEL_LOG_PATH_b31c"
	path := filepath.Join(t.TempDir(), sentinel, "diagnostics.log")
	_, err := NewLogger(Options{Destination: "file", FilePath: path})
	if err == nil {
		t.Fatal("expected missing-directory error")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("error exposed log path: %v", err)
	}
}

func TestExistingPermissiveLogFileRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.log")
	if err := os.WriteFile(path, []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLogger(Options{Destination: "file", FilePath: path}); err == nil {
		t.Fatal("group-readable log file accepted")
	}
}

func TestSymlinkLogFileRejected(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.log")
	if err := os.WriteFile(realPath, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(realPath, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := NewLogger(Options{Destination: "file", FilePath: link}); err == nil {
		t.Fatal("symlink log file accepted")
	}
}

func TestCloseIsIdempotentAndRecordAfterCloseFails(t *testing.T) {
	captureStderr(t)
	logger, err := NewLogger(Options{Destination: "stderr"})
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Record(context.Background(), Event{Code: "info.x"}); err == nil {
		t.Fatal("closed logger accepted an event")
	}
}

func TestRecordContextCancellation(t *testing.T) {
	captureStderr(t)
	logger, err := NewLogger(Options{Destination: "stderr"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := logger.Record(ctx, Event{Code: "info.x"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Record error = %v, want context.Canceled", err)
	}
}

func TestNewLoggerCreationFailureRemovesNewFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	checkErr := errors.New("post-create check failed")
	old := checkNewLogFile
	t.Cleanup(func() { checkNewLogFile = old })
	checkNewLogFile = func(*os.File) error { return checkErr }

	if _, err := NewLogger(Options{Destination: "file", FilePath: path}); err == nil {
		t.Fatal("NewLogger succeeded despite a post-create failure")
	} else if !errors.Is(err, checkErr) {
		t.Fatalf("NewLogger error = %v, want post-create failure", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rejected log file survived: %v", err)
	}
}

func TestNewLoggerCleanupFailureIsSurfaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	checkErr := errors.New("post-create check failed")
	removeErr := errors.New("log removal failed")
	oldCheck := checkNewLogFile
	oldRemove := removeLogFile
	t.Cleanup(func() {
		checkNewLogFile = oldCheck
		removeLogFile = oldRemove
		_ = os.Remove(path)
	})
	checkNewLogFile = func(*os.File) error { return checkErr }
	removeLogFile = func(string) error { return removeErr }

	if _, err := NewLogger(Options{Destination: "file", FilePath: path}); err == nil {
		t.Fatal("NewLogger succeeded despite a post-create failure")
	} else {
		if !errors.Is(err, checkErr) {
			t.Fatalf("NewLogger error = %v, want post-create failure", err)
		}
		if !errors.Is(err, removeErr) {
			t.Fatalf("NewLogger error = %v, want joined cleanup failure", err)
		}
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("log file was removed despite the injected failure: %v", err)
	}
}

func TestRotationCreationFailureRemovesNewFileAndSurfacesCleanup(t *testing.T) {
	captureFailures(t)
	path := filepath.Join(t.TempDir(), "rotation.log")
	checkErr := errors.New("post-create check failed")
	removeErr := errors.New("log removal failed")
	oldCheck := checkNewLogFile
	oldRemove := removeLogFile
	t.Cleanup(func() {
		checkNewLogFile = oldCheck
		removeLogFile = oldRemove
		_ = os.Remove(path)
	})
	checks := 0
	checkNewLogFile = func(*os.File) error {
		checks++
		if checks == 1 {
			return nil
		}
		return checkErr
	}
	removeLogFile = func(name string) error {
		if name == path {
			return removeErr
		}
		return os.Remove(name)
	}

	logger, err := NewLogger(Options{
		Destination:  "file",
		FilePath:     path,
		MaxFileBytes: 420,
		MaxFiles:     2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }() // best-effort teardown: the assertions above cover logging behaviour
	var recordErr error
	for i := 0; i < 20; i++ {
		recordErr = logger.Record(context.Background(), Event{
			Code:      "info.progress",
			Reference: strings.Repeat("r", 80),
		})
		if recordErr != nil {
			break
		}
	}
	if recordErr == nil {
		t.Fatal("rotation creation failure was not reported")
	}
	if !errors.Is(recordErr, checkErr) {
		t.Fatalf("Record error = %v, want post-create failure", recordErr)
	}
	if !errors.Is(recordErr, removeErr) {
		t.Fatalf("Record error = %v, want joined cleanup failure", recordErr)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("rotation file was removed despite the injected failure: %v", err)
	}
}

var _ = fs.ErrNotExist
