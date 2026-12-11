//go:build !windows

package diagnostics

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkPrivateLogPath(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fail("new_logger", errInvalidOptions)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("new_logger", errInvalidOptions)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("new_logger", errInvalidOptions)
	}
	if fi.Mode().Perm() != 0o600 {
		return fail("new_logger", errInvalidOptions)
	}
	return checkNoLogACL(path)
}

func checkPrivateLogHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("new_logger", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("new_logger", errInvalidOptions)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("new_logger", errInvalidOptions)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("new_logger", errInvalidOptions)
	}
	if fi.Mode().Perm() != 0o600 {
		return fail("new_logger", errInvalidOptions)
	}
	return checkNoLogACLHandle(f.Fd())
}

func applyPrivateLogFile(f *os.File) error {
	if err := f.Chmod(0o600); err != nil {
		return wrap("new_logger", err)
	}
	return nil
}

func openPrivateLog(path string, create bool) (*os.File, error) {
	flags := unix.O_WRONLY | unix.O_APPEND | unix.O_CLOEXEC | unix.O_NOFOLLOW
	if create {
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	fd, err := unix.Open(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
