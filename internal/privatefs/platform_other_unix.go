//go:build !windows && !linux

package privatefs

import "os"

func checkNoExtendedACL(string) error                 { return nil }
func checkNoExtendedACLHandle(uintptr) error          { return nil }
func renameNoReplace(stage, destination string) error { return os.Rename(stage, destination) }
func defaultAtomicFilesystemOK(string) error          { return nil }
