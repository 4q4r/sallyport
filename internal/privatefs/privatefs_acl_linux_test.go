//go:build linux

package privatefs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const aclUndefinedID = uint32(0xffffffff)

// defaultACLBlob builds a valid POSIX default ACL with one named user entry
// and a mask. The kernel accepts this as system.posix_acl_default on a
// directory; children inherit it as their access ACL.
func defaultACLBlob(id uint32, perm uint16) []byte {
	const (
		aclUserObj  = uint16(0x01)
		aclUser     = uint16(0x02)
		aclGroupObj = uint16(0x04)
		aclMask     = uint16(0x10)
		aclOther    = uint16(0x20)
	)
	entries := []struct {
		tag  uint16
		perm uint16
		id   uint32
	}{
		{aclUserObj, 6, aclUndefinedID},
		{aclUser, perm, id},
		{aclGroupObj, 0, aclUndefinedID},
		{aclMask, perm, aclUndefinedID},
		{aclOther, 0, aclUndefinedID},
	}
	blob := make([]byte, 4+len(entries)*8)
	binary.LittleEndian.PutUint32(blob[0:4], 2)
	for index, entry := range entries {
		offset := 4 + index*8
		binary.LittleEndian.PutUint16(blob[offset:offset+2], entry.tag)
		binary.LittleEndian.PutUint16(blob[offset+2:offset+4], entry.perm)
		binary.LittleEndian.PutUint32(blob[offset+4:offset+8], entry.id)
	}
	return blob
}

func setDefaultACL(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Setxattr(dir, "system.posix_acl_default", defaultACLBlob(65534, 7), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("POSIX ACLs unavailable: %v", err)
		}
		t.Fatalf("Setxattr default ACL: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Removexattr(dir, "system.posix_acl_default")
	})
}

func TestOpenRootRejectsInheritedDefaultACLAndRemovesCreatedDir(t *testing.T) {
	parent := t.TempDir()
	setDefaultACL(t, parent)
	dir := filepath.Join(parent, "private-root")
	if _, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"}); err == nil {
		t.Fatal("OpenRoot accepted a directory inheriting a default ACL")
	} else if !errors.Is(err, errExtendedACL) {
		t.Fatalf("OpenRoot error = %v, want errExtendedACL", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created directory survived a rejected root: %v", err)
	}
}

func TestOpenRootCleanupFailureIsSurfaced(t *testing.T) {
	parent := t.TempDir()
	setDefaultACL(t, parent)
	dir := filepath.Join(parent, "private-root")
	removeErr := errors.New("directory removal failed")
	old := removePrivateDir
	t.Cleanup(func() {
		removePrivateDir = old
		_ = os.RemoveAll(dir)
	})
	removePrivateDir = func(string) error { return removeErr }
	if _, err := OpenRoot(Options{Directory: dir, Generation: "g", Purpose: "test"}); err == nil {
		t.Fatal("OpenRoot accepted a directory inheriting a default ACL")
	} else {
		if !errors.Is(err, errExtendedACL) {
			t.Fatalf("OpenRoot error = %v, want errExtendedACL", err)
		}
		if !errors.Is(err, removeErr) {
			t.Fatalf("OpenRoot error = %v, want joined cleanup failure", err)
		}
	}
}

func TestRootOpenRejectsInheritedDefaultACLAndRemovesFile(t *testing.T) {
	root, rootDir := openTestRoot(t)
	setDefaultACL(t, rootDir)
	if _, err := root.Open("secret"); err == nil {
		t.Fatal("Root.Open accepted a file inheriting a default ACL")
	} else if !errors.Is(err, errExtendedACL) {
		t.Fatalf("Root.Open error = %v, want errExtendedACL", err)
	}
	if _, err := os.Lstat(filepath.Join(rootDir, "secret")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected file survived: %v", err)
	}
	if len(root.owned) != 0 {
		t.Fatalf("rejected file is still owned: %v", root.owned)
	}
}

func TestCreateStageRejectsInheritedDefaultACL(t *testing.T) {
	root, rootDir := openTestRoot(t)
	setDefaultACL(t, rootDir)
	if _, _, err := root.createStage(); err == nil {
		t.Fatal("createStage accepted a file inheriting a default ACL")
	} else if !errors.Is(err, errExtendedACL) {
		t.Fatalf("createStage error = %v, want errExtendedACL", err)
	}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected stage survived: %v", entries)
	}
}

func TestRootOpenCleanupFailureIsTracked(t *testing.T) {
	root, rootDir := openTestRoot(t)
	checkErr := errors.New("post-create check failed")
	removeErr := errors.New("file removal failed")
	oldCheck := checkNewPrivateFile
	oldRemove := removePrivateArtifact
	t.Cleanup(func() {
		checkNewPrivateFile = oldCheck
		removePrivateArtifact = oldRemove
	})
	checkNewPrivateFile = func(*os.File) error { return checkErr }
	removePrivateArtifact = func(*os.Root, string) error { return removeErr }

	if _, err := root.Open("secret"); err == nil {
		t.Fatal("Root.Open succeeded despite a post-create check failure")
	} else {
		if !errors.Is(err, checkErr) {
			t.Fatalf("Root.Open error = %v, want post-create failure", err)
		}
		if !errors.Is(err, removeErr) {
			t.Fatalf("Root.Open error = %v, want removal failure", err)
		}
	}
	if _, ok := root.owned["secret"]; !ok {
		t.Fatal("artifact with a failed removal is not tracked for Cleanup")
	}
	if _, err := os.Lstat(filepath.Join(rootDir, "secret")); err != nil {
		t.Fatalf("artifact was removed despite the injected failure: %v", err)
	}
	if err := root.Remove("secret"); err != nil {
		t.Fatalf("Remove tracked artifact: %v", err)
	}
}

func TestCreateStageCleanupFailureIsTracked(t *testing.T) {
	root, rootDir := openTestRoot(t)
	checkErr := errors.New("post-create check failed")
	removeErr := errors.New("file removal failed")
	oldCheck := checkNewPrivateFile
	oldRemove := removePrivateArtifact
	t.Cleanup(func() {
		checkNewPrivateFile = oldCheck
		removePrivateArtifact = oldRemove
	})
	checkNewPrivateFile = func(*os.File) error { return checkErr }
	removePrivateArtifact = func(*os.Root, string) error { return removeErr }

	if _, _, err := root.createStage(); err == nil {
		t.Fatal("createStage succeeded despite a post-create check failure")
	} else {
		if !errors.Is(err, checkErr) {
			t.Fatalf("createStage error = %v, want post-create failure", err)
		}
		if !errors.Is(err, removeErr) {
			t.Fatalf("createStage error = %v, want removal failure", err)
		}
	}
	if len(root.owned) != 1 {
		t.Fatalf("owned artifacts = %v, want one tracked stage", root.owned)
	}
	var name string
	for owned := range root.owned {
		name = owned
	}
	if _, err := os.Lstat(filepath.Join(rootDir, name)); err != nil {
		t.Fatalf("stage was removed despite the injected failure: %v", err)
	}
	if err := root.Remove(name); err != nil {
		t.Fatalf("Remove tracked stage: %v", err)
	}
}
