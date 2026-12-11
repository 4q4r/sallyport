//go:build !windows

package credential

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkPrivateSource(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fail("read_source", errInvalidSource)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("read_source", errInvalidSource)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("read_source", errInvalidSource)
	}
	if fi.Mode().Perm() != 0o600 {
		return fail("read_source", errInvalidSource)
	}
	return checkNoSourceACL(path)
}

func checkPrivateSourceHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("read_source", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("read_source", errInvalidSource)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("read_source", errInvalidSource)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("read_source", errInvalidSource)
	}
	if fi.Mode().Perm() != 0o600 {
		return fail("read_source", errInvalidSource)
	}
	return checkNoSourceACLHandle(f.Fd())
}

func openPrivateSource(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func validateAgentEndpoint(endpoint string) error {
	if endpoint == "" || endpoint[0] != '/' {
		return fail("agent", errAgentEndpoint)
	}
	info, err := os.Lstat(endpoint)
	if err != nil {
		return wrap("agent", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fail("agent", errAgentEndpoint)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("agent", errAgentEndpoint)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("agent", errAgentEndpoint)
	}
	if info.Mode().Perm() != 0o600 {
		return fail("agent", errAgentEndpoint)
	}
	return checkNoSourceACL(endpoint)
}
