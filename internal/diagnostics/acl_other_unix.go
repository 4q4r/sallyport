//go:build !windows && !linux

package diagnostics

import "errors"

// errUnsupportedPlatform is returned instead of silently skipping ACL
// verification on POSIX platforms whose ACL model is not implemented here.
var errUnsupportedPlatform = errors.New("platform does not support extended ACL verification")

func checkNoLogACL(string) error { return fail("new_logger", errUnsupportedPlatform) }
func checkNoLogACLHandle(uintptr) error {
	return fail("new_logger", errUnsupportedPlatform)
}
