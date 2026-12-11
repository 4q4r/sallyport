//go:build !windows && !linux

package diagnostics

func checkNoLogACL(string) error        { return nil }
func checkNoLogACLHandle(uintptr) error { return nil }
