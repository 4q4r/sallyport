//go:build windows

package privatefs

import "testing"

func checkPrivateOwner(t *testing.T, path string) {
	t.Helper()
	checkWindowsPrivateACL(t, path)
}

func sameDevice(t *testing.T, a, b string) bool {
	t.Helper()
	return windowsSameVolume(t, a, b)
}
