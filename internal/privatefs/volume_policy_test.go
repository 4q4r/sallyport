package privatefs

import (
	"errors"
	"testing"
)

func TestVolumePolicy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		remote  bool
		fsName  string
		wantErr bool
	}{
		{name: "local ntfs", fsName: "NTFS"},
		{name: "local ntfs lowercase", fsName: "ntfs"},
		{name: "local refs", fsName: "ReFS"},
		{name: "local csvfs", fsName: "CSVFS"},
		{name: "local ntfs with space", fsName: " NTFS "},
		{name: "remote ntfs", remote: true, fsName: "NTFS", wantErr: true},
		{name: "local fat32", fsName: "FAT32", wantErr: true},
		{name: "local exfat", fsName: "exFAT", wantErr: true},
		{name: "empty filesystem name", fsName: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := volumePolicy(tc.remote, tc.fsName)
			if tc.wantErr {
				if !errors.Is(err, errUnsupportedFS) {
					t.Fatalf("volumePolicy(%v, %q) = %v, want errUnsupportedFS", tc.remote, tc.fsName, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("volumePolicy(%v, %q) = %v, want nil", tc.remote, tc.fsName, err)
			}
		})
	}
}
