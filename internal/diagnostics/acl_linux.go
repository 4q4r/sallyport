//go:build linux

package diagnostics

import (
	"errors"

	"golang.org/x/sys/unix"
)

func checkNoLogACL(path string) error {
	_, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("new_logger", errInvalidOptions)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("new_logger", err)
	}
}

func checkNoLogACLHandle(fd uintptr) error {
	_, err := unix.Fgetxattr(int(fd), "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return fail("new_logger", errInvalidOptions)
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return nil
	default:
		return wrap("new_logger", err)
	}
}
