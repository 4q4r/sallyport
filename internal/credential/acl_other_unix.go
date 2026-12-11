//go:build !windows && !linux

package credential

func checkNoSourceACL(string) error        { return nil }
func checkNoSourceACLHandle(uintptr) error { return nil }
