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

// POSIX ACLs live in two xattrs. A directory can carry a default ACL even when
// its access ACL looks minimal; new children inherit that default ACL, so both
// keys are rejected wherever a private path or handle is verified.
var privateACLXattrs = [...]string{
	"system.posix_acl_access",
	"system.posix_acl_default",
}

func checkNoExtendedACL(path string) error {
	for _, name := range privateACLXattrs {
		_, err := unix.Getxattr(path, name, nil)
		switch {
		case err == nil:
			return fail("private", errExtendedACL)
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
			continue
		default:
			return wrap("private", err)
		}
	}
	return nil
}

func checkNoExtendedACLHandle(fd uintptr) error {
	for _, name := range privateACLXattrs {
		_, err := unix.Fgetxattr(int(fd), name, nil)
		switch {
		case err == nil:
			return fail("private", errExtendedACL)
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
			continue
		default:
			return wrap("private", err)
		}
	}
	return nil
}

// renameNoReplace never falls back to a replacing rename. The destination must
// not exist; if the kernel or filesystem does not implement RENAME_NOREPLACE,
// the caller fails closed in PrepareAtomic's capability probe before a stage is
// created. Linux >= 3.15 with ext4, XFS, Btrfs, tmpfs, overlayfs, f2fs and
// similar local filesystems is the supported envelope; NFS/CIFS/FUSE/V9FS are
// rejected by defaultAtomicFilesystemOK.
func renameNoReplace(stage, destination string) error {
	return unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE)
}

// renameat2ProbeNoReplace is the probe's syscall seam. Tests substitute the
// result to exercise the unsupported and flag-ignored branches without mount
// privileges; the production commit path in renameNoReplace never uses it.
var renameat2ProbeNoReplace = func(stage, destination string) error {
	return unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE)
}

// platformProbeRenameNoReplace proves the destination filesystem implements
// RENAME_NOREPLACE before any stage is created. The private root is on the
// same verified device as the destination. Two empty files are created; a
// no-replace rename of the first onto the existing second must fail with
// EEXIST. Any other result fails closed and the probes are removed.
func platformProbeRenameNoReplace(dir string) error {
	first, err := os.CreateTemp(dir, ".rename-probe-a-*")
	if err != nil {
		return wrap("prepare", err)
	}
	firstName := first.Name()
	if err := first.Close(); err != nil {
		return errors.Join(wrap("prepare", err), removeProbe(firstName))
	}

	second, err := os.CreateTemp(dir, ".rename-probe-b-*")
	if err != nil {
		return errors.Join(wrap("prepare", err), removeProbe(firstName))
	}
	secondName := second.Name()
	if err := second.Close(); err != nil {
		return errors.Join(wrap("prepare", err), removeProbe(firstName), removeProbe(secondName))
	}

	probeErr := renameat2ProbeNoReplace(firstName, secondName)
	var result error
	switch {
	case errors.Is(probeErr, unix.EEXIST):
		result = nil
	case errors.Is(probeErr, unix.ENOSYS),
		errors.Is(probeErr, unix.EINVAL),
		errors.Is(probeErr, unix.EOPNOTSUPP):
		result = fail("prepare", errUnsupportedFS)
	case probeErr == nil:
		// RENAME_NOREPLACE replaced the probe destination: the filesystem does
		// not honor the flag, so a commit could clobber a concurrent creator.
		result = fail("prepare", errors.New("RENAME_NOREPLACE did not preserve the probe destination"))
	default:
		result = wrap("prepare", probeErr)
	}
	return errors.Join(result, removeProbe(firstName), removeProbe(secondName))
}

func removeProbe(path string) error {
	err := os.Remove(path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return wrap("prepare", err)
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
