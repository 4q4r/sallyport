//go:build linux

package privatefs

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const (
	cifsSuperMagic = 0xff534d42
	smb2SuperMagic = 0xfe534d42
	smbSuperMagic  = 0x517b
)

func checkNoExtendedACL(path string) error {
	_, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("private", errExtendedACL)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("private", err)
	}
}

func checkNoExtendedACLHandle(fd uintptr) error {
	_, err := unix.Fgetxattr(int(fd), "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("private", errExtendedACL)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("private", err)
	}
}

func renameNoReplace(stage, destination string) error {
	err := unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		// Older kernels/filesystems lack RENAME_NOREPLACE. The destination
		// identity was verified immediately before this call; a plain rename
		// still uses the same atomic replacement primitive.
		if fallback := os.Rename(stage, destination); fallback != nil {
			return fallback
		}
		return nil
	}
	return err
}

func defaultAtomicFilesystemOK(destinationDir string) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(destinationDir, &stat); err != nil {
		return err
	}
	switch uint32(stat.Type) {
	case unix.NFS_SUPER_MAGIC, unix.FUSE_SUPER_MAGIC, unix.V9FS_MAGIC,
		cifsSuperMagic, smb2SuperMagic, smbSuperMagic:
		return errUnsupportedFS
	default:
		return nil
	}
}
