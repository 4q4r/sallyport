//go:build !windows && !linux

package privatefs

import "errors"

// errUnsupportedPlatform is returned instead of silently skipping ACL,
// capability or rename checks on POSIX platforms whose ACL model has not been
// implemented (macOS, the BSDs). Failing closed keeps an unverified platform
// from looking private when it is not.
var errUnsupportedPlatform = errors.New("platform does not support private filesystem verification")

func checkNoExtendedACL(string) error        { return fail("private", errUnsupportedPlatform) }
func checkNoExtendedACLHandle(uintptr) error { return fail("private", errUnsupportedPlatform) }
func renameNoReplace(string, string) error   { return fail("commit", errUnsupportedPlatform) }
func platformProbeRenameNoReplace(string) error {
	return fail("prepare", errUnsupportedPlatform)
}
func defaultAtomicFilesystemOK(string) error { return fail("prepare", errUnsupportedPlatform) }
