package privatefs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func openTestRoot(t *testing.T) (*Root, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private-root")
	root, err := OpenRoot(Options{Directory: dir, Generation: "generation-1", Purpose: "test"})
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() {
		_ = root.Cleanup(context.Background())
	})
	return root, dir
}

func TestOpenRootCreatesPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-root")
	root, err := OpenRoot(Options{Directory: dir, Generation: "generation-1", Purpose: "test"})
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Cleanup(context.Background()) }() // best-effort teardown
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat root: %v", err)
	}
	if !fi.IsDir() {
		t.Fatalf("root is not a directory: %v", fi.Mode())
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("root mode = %04o, want 0700", fi.Mode().Perm())
	}
	checkPrivateOwner(t, dir)
}

func TestOpenRootRejectsPermissiveExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared-root")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"}); err == nil {
		t.Fatal("OpenRoot accepted a shared directory")
	}
}

func TestOpenRootRejectsSymlinkRoot(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := OpenRoot(Options{Directory: link, Generation: "g", Purpose: "test"}); err == nil {
		t.Fatal("OpenRoot accepted a symlink root")
	}
}

func TestOpenRootRejectsInvalidOptions(t *testing.T) {
	base := t.TempDir()
	cases := []Options{
		{Directory: filepath.Join(base, "relative"), Generation: "", Purpose: "test"},
		{Directory: filepath.Join(base, "relative"), Generation: "g", Purpose: ""},
		{Directory: "relative/path", Generation: "g", Purpose: "test"},
		{Directory: filepath.Join(base, "bad\x00name"), Generation: "g", Purpose: "test"},
	}
	for i, opts := range cases {
		if _, err := OpenRoot(opts); err == nil {
			t.Fatalf("case %d: OpenRoot accepted invalid options", i)
		}
	}
}

func TestRootOpenCreatesPrivateFile(t *testing.T) {
	root, _ := openTestRoot(t)
	f, err := root.Open("output.bin")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := f.Write([]byte("payload")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(root.dir, "output.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", fi.Mode().Perm())
	}
	checkPrivateOwner(t, filepath.Join(root.dir, "output.bin"))
	again, err := root.Open("output.bin")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	data := make([]byte, 7)
	if _, err := again.Read(data); err != nil {
		t.Fatal(err)
	}
	if string(data) != "payload" {
		t.Fatalf("data = %q", data)
	}
	_ = again.Close() // best-effort close: the read above is the assertion
}

func TestRootOpenRefusesSymlinkEscape(t *testing.T) {
	root, _ := openTestRoot(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root.dir, "escape")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := root.Open("escape"); err == nil {
		t.Fatal("Open followed a symlink outside the root")
	}
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "outside" {
		t.Fatalf("outside file changed: %q %v", data, err)
	}
}

func TestRootOpenRefusesSymlinkedComponent(t *testing.T) {
	root, _ := openTestRoot(t)
	outsideDir := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(root.dir, "linkdir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := root.Open(filepath.Join("linkdir", "nested.bin")); err == nil {
		t.Fatal("Open followed a symlinked component")
	}
	if _, err := os.Lstat(filepath.Join(outsideDir, "nested.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("outside directory was touched: %v", err)
	}
}

func TestRootOpenRefusesNonPrivateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "adopted")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "operator.txt")
	if err := os.WriteFile(shared, []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"})
	if err != nil {
		t.Fatalf("OpenRoot adopt: %v", err)
	}
	defer func() { _ = root.Cleanup(context.Background()) }() // best-effort teardown
	if _, err := root.Open("operator.txt"); err == nil {
		t.Fatal("Open accepted a group-readable file")
	}
}

func TestRootOpenRejectsEscapingNames(t *testing.T) {
	root, _ := openTestRoot(t)
	for _, name := range []string{"", ".", "..", "../escape", "/etc/passwd", "a/../../escape"} {
		if _, err := root.Open(name); err == nil {
			t.Fatalf("Open(%q) succeeded", name)
		}
	}
}

func TestRootRemoveAndCleanupOwnership(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "adopted")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	operatorFile := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(operatorFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("keep.txt"); err == nil {
		t.Fatal("Remove deleted an untracked operator file")
	}
	f, err := root.Open("owned.bin")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close() // best-effort close: the test asserts the filesystem effect, not the close
	if err := root.Remove("owned.bin"); err != nil {
		t.Fatalf("Remove owned file: %v", err)
	}
	f2, err := root.Open("owned2.bin")
	if err != nil {
		t.Fatal(err)
	}
	_ = f2.Close() // best-effort close: Cleanup below verifies removal
	if err := root.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "owned2.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("owned file survived cleanup: %v", err)
	}
	if data, err := os.ReadFile(operatorFile); err != nil || string(data) != "keep" {
		t.Fatalf("operator file damaged: %q %v", data, err)
	}
	if err := root.Cleanup(context.Background()); err != nil {
		t.Fatalf("second Cleanup: %v", err)
	}
}

func TestCleanupRemovesCreatedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "created-root")
	root, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := root.Open("x")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close() // best-effort close: the test asserts the filesystem effect, not the close
	if err := root.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created root survived cleanup: %v", err)
	}
}

func TestCleanupClosesRootBeforeRemovingCreatedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "created-root")
	root, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"})
	if err != nil {
		t.Fatal(err)
	}
	original := removeRootDir
	t.Cleanup(func() { removeRootDir = original })

	var called bool
	var probeErr error
	removeRootDir = func(path string) error {
		called = true
		_, probeErr = root.root.Stat(".")
		return original(path)
	}

	if err := root.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if !called {
		t.Fatal("Cleanup did not remove the created directory through the removal hook")
	}
	if probeErr == nil {
		t.Fatal("created directory was removed while the root handle was still open")
	}
	if !errors.Is(probeErr, fs.ErrClosed) {
		t.Fatalf("root handle probe error = %v, want fs.ErrClosed", probeErr)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created root survived cleanup: %v", err)
	}
}

func TestCleanupCancellationIsExplicit(t *testing.T) {
	root, dir := openTestRoot(t)
	for _, name := range []string{"a", "b"} {
		f, err := root.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close() // best-effort close: the test asserts the filesystem effect, not the close
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := root.Cleanup(ctx)
	if err == nil {
		t.Fatal("Cleanup with cancelled context returned nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Cleanup error does not expose cancellation: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(dir, "a")); statErr != nil {
		t.Fatalf("cancelled cleanup removed files: %v", statErr)
	}
	_ = os.Remove(filepath.Join(dir, "a"))
	_ = os.Remove(filepath.Join(dir, "b"))
	_ = os.Remove(dir)
}

func TestCleanupFailureIsVisible(t *testing.T) {
	root, dir := openTestRoot(t)
	f, err := root.Open("replace-me")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close() // best-effort close: the test asserts the filesystem effect, not the close
	if err := os.Remove(filepath.Join(dir, "replace-me")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "replace-me", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.Cleanup(context.Background()); err == nil {
		t.Fatal("Cleanup hid a removal failure")
	}
	_ = os.RemoveAll(dir)
}

func TestRootPathIdentitySurvivesDirectorySwap(t *testing.T) {
	root, dir := openTestRoot(t)
	moved := dir + "-moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := root.Open("identity.bin")
	if err != nil {
		t.Fatalf("Open after swap: %v", err)
	}
	_ = f.Close() // best-effort close: the test asserts the filesystem effect, not the close
	if _, err := os.Lstat(filepath.Join(moved, "identity.bin")); err != nil {
		t.Fatalf("file did not land in the original directory: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "identity.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("file landed in the replacement directory: %v", err)
	}
	if err := root.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Lstat(dir); err != nil {
		t.Fatalf("cleanup removed a replacement directory it does not own: %v", err)
	}
	_ = os.RemoveAll(moved)
	_ = os.Remove(dir)
}

func TestErrorsDoNotExposeSourcePaths(t *testing.T) {
	const sentinel = "SENTINEL_SECRET_7c1f"
	dir := filepath.Join(t.TempDir(), sentinel)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("error exposed the rejected path: %v", err)
	}
}

var _ = contract.Generation("")
