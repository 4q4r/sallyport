//go:build linux

package diagnostics

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func defaultLogACLBlob(id uint32, perm uint16) []byte {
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
		{aclUserObj, 6, 0xffffffff},
		{aclUser, perm, id},
		{aclGroupObj, 0, 0xffffffff},
		{aclMask, perm, 0xffffffff},
		{aclOther, 0, 0xffffffff},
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

func TestNewLoggerRejectsInheritedDefaultACL(t *testing.T) {
	dir := t.TempDir()
	if err := unix.Setxattr(dir, "system.posix_acl_default", defaultLogACLBlob(65534, 7), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("POSIX ACLs unavailable: %v", err)
		}
		t.Fatalf("Setxattr default ACL: %v", err)
	}
	t.Cleanup(func() { _ = unix.Removexattr(dir, "system.posix_acl_default") })

	path := filepath.Join(dir, "diagnostics.log")
	if _, err := NewLogger(Options{Destination: "file", FilePath: path}); err == nil {
		t.Fatal("NewLogger accepted a file inheriting a default ACL")
	} else if !errors.Is(err, errInvalidOptions) {
		t.Fatalf("NewLogger error = %v, want errInvalidOptions", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected log file survived: %v", err)
	}
}
