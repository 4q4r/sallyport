package privatefs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func prepareDestination(t *testing.T, content string, mode os.FileMode) (string, string) {
	t.Helper()
	base := t.TempDir()
	dest := filepath.Join(base, "destination.txt")
	if content != "" || mode != 0 {
		if err := os.WriteFile(dest, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dest, mode); err != nil {
			t.Fatal(err)
		}
	}
	return base, dest
}

func TestPrepareAtomicDoesNotTouchDestination(t *testing.T) {
	root, rootDir := openTestRoot(t)
	base := t.TempDir()
	dest := filepath.Join(base, "target.txt")
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 4)
	if err != nil {
		t.Fatalf("PrepareAtomic: %v", err)
	}
	defer func() { _ = target.Abort(context.Background()) }() // best-effort teardown: the test asserts the destination stays untouched
	if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("destination was created or touched: %v", err)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("prepare created entries in the destination directory: %v", entries)
	}
	stageEntries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(stageEntries) != 1 {
		t.Fatalf("expected one private stage, got %d", len(stageEntries))
	}
	if stageEntries[0].IsDir() {
		t.Fatal("stage is not a file")
	}
}

func TestPrepareAtomicRejectsMissingDestinationDirectoryWithoutCreatingIt(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	missing := filepath.Join(base, "missing")
	dest := filepath.Join(missing, "target.txt")
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a missing destination directory")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("prepare created the destination directory: %v", err)
	}
}

func TestPrepareAtomicRejectsDestinationOutsideAllowedRoots(t *testing.T) {
	root, _ := openTestRoot(t)
	allowed := t.TempDir()
	outside := t.TempDir()
	dest := filepath.Join(outside, "target.txt")
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{allowed}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted an outside destination")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("outside destination touched: %v", err)
	}
}

func TestPrepareAtomicRejectsEmptyAllowedRoots(t *testing.T) {
	root, _ := openTestRoot(t)
	dest := filepath.Join(t.TempDir(), "target.txt")
	if _, err := PrepareAtomic(context.Background(), root, dest, nil, 1); err == nil {
		t.Fatal("PrepareAtomic accepted no allowed roots")
	}
}

func TestPrepareAtomicRejectsSymlinkDestination(t *testing.T) {
	root, _ := openTestRoot(t)
	base, _ := prepareDestination(t, "original", 0o600)
	target := filepath.Join(base, "real.txt")
	link := filepath.Join(base, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := PrepareAtomic(context.Background(), root, link, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a symlink destination")
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("symlink target touched: %v", err)
	}
}

func TestPrepareAtomicRejectsSymlinkedParent(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "escape")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	dest := filepath.Join(base, "escape", "target.txt")
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a symlinked parent")
	}
	if _, err := os.Lstat(filepath.Join(outside, "target.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("outside directory touched: %v", err)
	}
}

func TestPrepareAtomicRejectsDirectoryDestination(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	dest := filepath.Join(base, "adir")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a directory destination")
	}
}

func TestPrepareAtomicRejectsUnsupportedFilesystemBeforeEffects(t *testing.T) {
	root, rootDir := openTestRoot(t)
	base := t.TempDir()
	dest := filepath.Join(base, "target.txt")
	old := atomicFilesystemOK
	atomicFilesystemOK = func(string) error { return errors.New("atomic replacement unsupported") }
	defer func() { atomicFilesystemOK = old }()
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted an unsupported filesystem")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("destination touched on unsupported filesystem: %v", err)
	}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("stage was created before capability rejection: %v", entries)
	}
}

func TestPrepareAtomicRejectsCrossVolume(t *testing.T) {
	shared := "/dev/shm"
	if fi, err := os.Stat(shared); err != nil || !fi.IsDir() {
		t.Skip("no /dev/shm")
	}
	base := t.TempDir()
	rootDir, err := os.MkdirTemp(shared, "sallyport-w3-")
	if err != nil {
		t.Skipf("cannot create fixture on /dev/shm: %v", err)
	}
	defer func() { _ = os.RemoveAll(rootDir) }() // best-effort teardown of the cross-volume fixture
	if err := os.Chmod(rootDir, 0o700); err != nil {
		t.Skipf("cannot chmod fixture: %v", err)
	}
	if sameDevice(t, rootDir, base) {
		t.Skip("fixture devices are identical")
	}
	root, err := OpenRoot(Options{Directory: rootDir, Generation: "g", Purpose: "test"})
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Cleanup(context.Background()) }() // best-effort teardown
	dest := filepath.Join(base, "target.txt")
	if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a cross-volume destination")
	}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("stage was created despite cross-volume rejection: %v", entries)
	}
}

func TestPrepareAtomicRejectsNegativeSize(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	if _, err := PrepareAtomic(context.Background(), root, filepath.Join(base, "x"), []string{base}, -1); err == nil {
		t.Fatal("PrepareAtomic accepted a negative size")
	}
}

func TestCommitReplacesExistingFileCompletely(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o644)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, int64(len("new-bytes")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new-bytes")); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if outcome != contract.CommitOutcome("committed") {
		t.Fatalf("outcome = %q", outcome)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "new-bytes" {
		t.Fatalf("destination = %q %v", data, err)
	}
	fi, err := os.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("destination mode = %04o, want preserved 0644", fi.Mode().Perm())
	}
}

func TestCommitCreatesNewFilePrivate(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	dest := filepath.Join(base, "new.txt")
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err != nil || outcome != contract.CommitOutcome("committed") {
		t.Fatalf("Commit = %q, %v", outcome, err)
	}
	fi, err := os.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("new destination mode = %04o, want 0600", fi.Mode().Perm())
	}
}

func TestCommitSizeMismatchPreservesDestination(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("bad")); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil {
		t.Fatal("Commit accepted a wrong-size stage")
	}
	if outcome != contract.CommitOutcome("failed") {
		t.Fatalf("outcome = %q, want failed", outcome)
	}
	data, readErr := os.ReadFile(dest)
	if readErr != nil || string(data) != "old-bytes" {
		t.Fatalf("destination changed: %q %v", data, readErr)
	}
	entries, _ := os.ReadDir(root.dir)
	if len(entries) != 0 {
		t.Fatalf("failed commit left a stage behind: %v", entries)
	}
}

func TestCommitDestinationIdentityChangeFailsBeforeReplacement(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("interloper"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil {
		t.Fatal("Commit replaced a destination whose identity changed")
	}
	if outcome != contract.CommitOutcome("failed") {
		t.Fatalf("outcome = %q", outcome)
	}
	data, _ := os.ReadFile(dest)
	if string(data) != "interloper" {
		t.Fatalf("interloper content replaced: %q", data)
	}
}

func TestCommitKnownFailurePreservesDestinationByteForByte(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(base, 0o700) }() // best-effort: restore permissions for TempDir removal
	outcome, err := target.Commit(context.Background())
	if err == nil {
		t.Fatal("Commit succeeded on a read-only destination directory")
	}
	if outcome != contract.CommitOutcome("failed") {
		t.Fatalf("outcome = %q, want failed", outcome)
	}
	data, readErr := os.ReadFile(dest)
	if readErr != nil || string(data) != "old-bytes" {
		t.Fatalf("destination not preserved: %q %v", data, readErr)
	}
	entries, _ := os.ReadDir(root.dir)
	if len(entries) != 0 {
		t.Fatalf("known failure left a stage behind: %v", entries)
	}
}

func TestCommitDiskFullFaultPreservesDestination(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	old := commitReplace
	commitReplace = func(string, string, bool) (contract.CommitOutcome, error) {
		return contract.CommitOutcome("failed"), syscall.ENOSPC
	}
	defer func() { commitReplace = old }()
	outcome, err := target.Commit(context.Background())
	if err == nil || outcome != contract.CommitOutcome("failed") {
		t.Fatalf("Commit = %q, %v; want failed with a disk fault", outcome, err)
	}
	data, readErr := os.ReadFile(dest)
	if readErr != nil || string(data) != "old-bytes" {
		t.Fatalf("destination changed under a disk fault: %q %v", data, readErr)
	}
	entries, _ := os.ReadDir(root.dir)
	if len(entries) != 0 {
		t.Fatalf("disk fault left a stage behind: %v", entries)
	}
}

func TestCommitUnknownCompletionIsReported(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	old := commitReplace
	commitReplace = func(string, string, bool) (contract.CommitOutcome, error) {
		return contract.CommitOutcome("unknown"), errors.New("ambiguous replacement result")
	}
	defer func() { commitReplace = old }()
	outcome, err := target.Commit(context.Background())
	if err == nil {
		t.Fatal("unknown completion returned nil error")
	}
	if outcome != contract.CommitOutcome("unknown") {
		t.Fatalf("outcome = %q, want unknown", outcome)
	}
	data, _ := os.ReadFile(dest)
	if string(data) != "old-bytes" {
		t.Fatalf("destination changed under ambiguous result: %q", data)
	}
	if _, statErr := os.Lstat(filepath.Join(root.dir, target.stageName)); statErr != nil {
		t.Fatalf("unknown outcome removed the stage, losing recovery evidence: %v", statErr)
	}
	if err := target.Abort(context.Background()); err == nil {
		t.Fatal("Abort after an attempted replacement returned nil")
	}
}

func TestCommitPerformsAtMostOneReplacement(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if outcome, err := target.Commit(context.Background()); err != nil || outcome != contract.CommitOutcome("committed") {
		t.Fatalf("first commit = %q, %v", outcome, err)
	}
	if err := os.WriteFile(dest, []byte("later"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil {
		t.Fatal("second Commit returned nil error")
	}
	if outcome != contract.CommitOutcome("committed") {
		t.Fatalf("second outcome = %q, want cached committed", outcome)
	}
	data, _ := os.ReadFile(dest)
	if string(data) != "later" {
		t.Fatalf("second Commit performed a replacement: %q", data)
	}
}

func TestCommitCancelledBeforeEffectIsNotAttempted(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome, err := target.Commit(ctx)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Commit error = %v, want cancellation", err)
	}
	if outcome != contract.CommitOutcome("not_attempted") {
		t.Fatalf("outcome = %q, want not_attempted", outcome)
	}
	if data, _ := os.ReadFile(dest); string(data) != "old" {
		t.Fatalf("destination changed: %q", data)
	}
	if err := target.Abort(context.Background()); err != nil {
		t.Fatalf("Abort after cancelled commit: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(root.dir, target.stageName)); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("abort did not remove the stage: %v", statErr)
	}
}

func TestAbortRemovesStageAndIsIdempotent(t *testing.T) {
	root, _ := openTestRoot(t)
	base := t.TempDir()
	target, err := PrepareAtomic(context.Background(), root, filepath.Join(base, "x"), []string{base}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Abort(context.Background()); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root.dir, target.stageName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stage survived abort: %v", err)
	}
	if err := target.Abort(context.Background()); err != nil {
		t.Fatalf("second Abort: %v", err)
	}
}

func TestAbortAfterCommitFails(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := target.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := target.Abort(context.Background()); err == nil {
		t.Fatal("Abort after commit returned nil")
	}
	if data, _ := os.ReadFile(dest); string(data) != "new" {
		t.Fatalf("destination damaged by abort: %q", data)
	}
}

func TestPrepareAtomicRejectsDestinationRoot(t *testing.T) {
	root, _ := openTestRoot(t)
	if _, err := PrepareAtomic(context.Background(), root, string(filepath.Separator), []string{string(filepath.Separator)}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a filesystem root destination")
	}
}

func TestPrepareAtomicRejectsNilRoot(t *testing.T) {
	base := t.TempDir()
	if _, err := PrepareAtomic(context.Background(), nil, filepath.Join(base, "x"), []string{base}, 1); err == nil {
		t.Fatal("PrepareAtomic accepted a nil root")
	}
}

func TestCommitAfterAbortReturnsNotAttempted(t *testing.T) {
	root, _ := openTestRoot(t)
	base, dest := prepareDestination(t, "old", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Abort(context.Background()); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil || !errors.Is(err, errAlreadyTried) {
		t.Fatalf("Commit after Abort error = %v, want errAlreadyTried", err)
	}
	if outcome != contract.CommitOutcome("not_attempted") {
		t.Fatalf("outcome = %q, want not_attempted", outcome)
	}
	if data, readErr := os.ReadFile(dest); readErr != nil || string(data) != "old" {
		t.Fatalf("destination changed: %q %v", data, readErr)
	}
}

func TestCommitRejectsReplacedStageIdentity(t *testing.T) {
	root, rootDir := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, int64(len("new-bytes")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new-bytes")); err != nil {
		t.Fatal(err)
	}
	stagePath := filepath.Join(rootDir, target.stageName)
	planted := filepath.Join(rootDir, "planted")
	if err := os.WriteFile(planted, []byte("BAD-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(planted, stagePath); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil || !errors.Is(err, errIdentity) {
		t.Fatalf("Commit error = %v, want identity failure", err)
	}
	if outcome != contract.CommitOutcome("failed") {
		t.Fatalf("outcome = %q, want failed", outcome)
	}
	if data, readErr := os.ReadFile(dest); readErr != nil || string(data) != "old-bytes" {
		t.Fatalf("destination changed: %q %v", data, readErr)
	}
	if _, statErr := os.Lstat(stagePath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("rejected stage survived: %v", statErr)
	}
}

func TestCommitRejectsRootPathSwap(t *testing.T) {
	root, rootDir := openTestRoot(t)
	base, dest := prepareDestination(t, "old-bytes", 0o600)
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, int64(len("new-bytes")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte("new-bytes")); err != nil {
		t.Fatal(err)
	}
	moved := rootDir + ".moved"
	if err := os.Rename(rootDir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applyPrivatePermissions(rootDir, true); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(rootDir, target.stageName)
	if err := os.WriteFile(planted, []byte("BAD-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, err := target.Commit(context.Background())
	if err == nil || !errors.Is(err, errIdentity) {
		t.Fatalf("Commit error = %v, want root identity failure", err)
	}
	if outcome != contract.CommitOutcome("failed") {
		t.Fatalf("outcome = %q, want failed", outcome)
	}
	if data, readErr := os.ReadFile(dest); readErr != nil || string(data) != "old-bytes" {
		t.Fatalf("destination changed: %q %v", data, readErr)
	}
	if data, readErr := os.ReadFile(planted); readErr != nil || string(data) != "BAD-BYTES" {
		t.Fatalf("planted file was moved into the destination: %q %v", data, readErr)
	}
	if _, statErr := os.Lstat(filepath.Join(moved, target.stageName)); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("stage in the moved root survived: %v", statErr)
	}
}

func TestPrepareAtomicRejectsRenameNoReplaceProbeFailure(t *testing.T) {
	flagIgnored := fail("prepare", errors.New("RENAME_NOREPLACE did not preserve the probe destination"))
	tests := []struct {
		name     string
		probeErr error
	}{
		{name: "unsupported filesystem", probeErr: fail("prepare", errUnsupportedFS)},
		{name: "flag ignored", probeErr: flagIgnored},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, rootDir := openTestRoot(t)
			base := t.TempDir()
			dest := filepath.Join(base, "target.txt")
			old := probeRenameNoReplace
			probeRenameNoReplace = func(string) error { return tc.probeErr }
			defer func() { probeRenameNoReplace = old }()
			if _, err := PrepareAtomic(context.Background(), root, dest, []string{base}, 1); err == nil {
				t.Fatal("PrepareAtomic accepted a filesystem without usable RENAME_NOREPLACE")
			}
			if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("destination touched after probe failure: %v", err)
			}
			entries, err := os.ReadDir(rootDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("stage was created after probe failure: %v", entries)
			}
		})
	}
}

func TestAtomicErrorsDoNotExposePayloadSentinels(t *testing.T) {
	const sentinel = "SENTINEL_PAYLOAD_93ac"
	root, _ := openTestRoot(t)
	base := t.TempDir()
	dest := filepath.Join(base, sentinel+".txt")
	target, err := PrepareAtomic(context.Background(), root, dest, []string{base}, int64(len(sentinel)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.File().Write([]byte(sentinel)); err != nil {
		t.Fatal(err)
	}
	old := commitReplace
	commitReplace = func(string, string, bool) (contract.CommitOutcome, error) {
		return contract.CommitOutcome("failed"), errors.New("replacement failed")
	}
	defer func() { commitReplace = old }()
	_, err = target.Commit(context.Background())
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("error exposed payload sentinel: %v", err)
	}
}
