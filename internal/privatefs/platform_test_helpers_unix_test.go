//go:build !windows

package privatefs

import (
	"os"
	"syscall"
	"testing"
)

func checkPrivateOwner(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no stat data for %s", path)
	}
	if int(st.Uid) != os.Geteuid() {
		t.Fatalf("%s owner uid = %d, want %d", path, st.Uid, os.Geteuid())
	}
}

func sameDevice(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := os.Stat(b)
	if err != nil {
		t.Fatal(err)
	}
	sa, ok := fa.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing stat a")
	}
	sb, ok := fb.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing stat b")
	}
	return sa.Dev == sb.Dev
}
