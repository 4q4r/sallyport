//go:build !windows && !linux

package credential

import "errors"

// errUnsupportedPlatform is returned instead of silently skipping ACL
// verification on POSIX platforms whose ACL model is not implemented here.
var errUnsupportedPlatform = errors.New("platform does not support extended ACL verification")

func checkNoSourceACL(string) error { return fail("read_source", errUnsupportedPlatform) }
func checkNoSourceACLHandle(uintptr) error {
	return fail("read_source", errUnsupportedPlatform)
}
