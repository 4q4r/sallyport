//go:build !windows

package privatefs

import (
	"errors"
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

func TestJoinSyncClose(t *testing.T) {
	syncErr := errors.New("sync denied")
	closeErr := errors.New("close denied")
	cases := []struct {
		name     string
		syncErr  error
		closeErr error
		wantNil  bool
		want     []error
		absent   []error
	}{
		{name: "both nil", wantNil: true},
		{name: "EINVAL tolerated", syncErr: syscall.EINVAL, wantNil: true},
		{name: "ENOTSUP tolerated", syncErr: syscall.ENOTSUP, wantNil: true},
		{name: "close only", closeErr: closeErr, want: []error{closeErr}},
		{name: "tolerated sync plus close", syncErr: syscall.EINVAL, closeErr: closeErr, want: []error{closeErr}, absent: []error{syscall.EINVAL}},
		{name: "both surfaced", syncErr: syncErr, closeErr: closeErr, want: []error{syncErr, closeErr}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := joinSyncClose(tc.syncErr, tc.closeErr)
			if tc.wantNil {
				if err != nil {
					t.Fatalf("joinSyncClose() = %v, want nil", err)
				}
				return
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Fatalf("joinSyncClose() = %v, want error chain containing %v", err, want)
				}
			}
			for _, absent := range tc.absent {
				if errors.Is(err, absent) {
					t.Fatalf("joinSyncClose() = %v, must not contain tolerated %v", err, absent)
				}
			}
		})
	}
}

func TestSyncDirectoryAcceptsADirectory(t *testing.T) {
	if err := syncDirectory(t.TempDir()); err != nil {
		t.Fatalf("syncDirectory: %v", err)
	}
}
