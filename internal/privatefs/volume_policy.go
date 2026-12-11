package privatefs

import "strings"

// volumePolicy is the platform-neutral part of the Windows atomic-filesystem
// policy. Remote volumes are never accepted, and only local NTFS, ReFS and
// CSVFS volumes are treated as capable of the ReplaceFileW/MoveFileEx
// semantics the atomic target relies on. The caller resolves the actual mount
// point before calling this helper.
func volumePolicy(remote bool, fsName string) error {
	if remote {
		return errUnsupportedFS
	}
	switch strings.ToUpper(strings.TrimSpace(fsName)) {
	case "NTFS", "REFS", "CSVFS":
		return nil
	default:
		return errUnsupportedFS
	}
}
