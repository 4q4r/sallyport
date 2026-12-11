//go:build linux

package credential

import (
	"errors"

	"golang.org/x/sys/unix"
)

func checkNoSourceACL(path string) error {
	_, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("read_source", errInvalidSource)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("read_source", err)
	}
}

func checkNoSourceACLHandle(fd uintptr) error {
	_, err := unix.Fgetxattr(int(fd), "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("read_source", errInvalidSource)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("read_source", err)
	}
}
