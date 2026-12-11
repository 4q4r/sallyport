//go:build windows

package diagnostics

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestCheckPrivateDACLPolicy(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	sddls := []struct {
		name    string
		sddl    string
		wantErr bool
	}{
		{name: "valid full control", sddl: "D:P(A;;FA;;;" + user.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)"},
		{name: "empty DACL", sddl: "D:P", wantErr: true},
		{name: "deny-only ACE", sddl: "D:P(D;;FA;;;WD)", wantErr: true},
		{name: "narrow user mask", sddl: "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + user.String() + ")", wantErr: true},
		{name: "missing user", sddl: "D:P(A;;FA;;;SY)(A;;FA;;;BA)", wantErr: true},
		{name: "missing system", sddl: "D:P(A;;FA;;;" + user.String() + ")(A;;FA;;;BA)", wantErr: true},
		{name: "missing administrators", sddl: "D:P(A;;FA;;;" + user.String() + ")(A;;FA;;;SY)", wantErr: true},
		{name: "extra principal", sddl: "D:P(A;;FA;;;" + user.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)", wantErr: true},
	}
	for _, tc := range sddls {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("SecurityDescriptorFromString(%q): %v", tc.sddl, err)
			}
			dacl, _, err := sd.DACL()
			if err != nil {
				t.Fatalf("DACL: %v", err)
			}
			err = checkPrivateDACL(user, dacl)
			if tc.wantErr && err == nil {
				t.Fatal("checkPrivateDACL accepted an invalid DACL")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("checkPrivateDACL rejected a valid DACL: %v", err)
			}
		})
	}
}
