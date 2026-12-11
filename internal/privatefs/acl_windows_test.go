//go:build windows

package privatefs

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkWindowsPrivateACL is only executed on a native Windows host. It mirrors
// production: a full-control protected DACL for the process identity, SYSTEM
// and Administrators, with no other principals and no inherited ACEs.
func checkWindowsPrivateACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatalf("owner: %v", err)
	}
	if !windowsAllowedSID(t, owner) {
		t.Fatalf("unexpected owner %s", owner)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL is not protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("dacl: %v", err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatal("missing or empty DACL")
	}
	haveUser, haveSystem, haveAdmins := false, false, false
	user := windowsCurrentUserSID(t)
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce: %v", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("unexpected ACE type %d", ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			t.Fatal("inherited ACE in a protected DACL")
		}
		if ace.Mask != fileAllAccess {
			t.Fatalf("ACE mask = %#x, want FILE_ALL_ACCESS", ace.Mask)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !windowsAllowedSID(t, sid) {
			t.Fatalf("DACL grants access to %s", sid)
		}
		switch sid.String() {
		case user:
			haveUser = true
		case "S-1-5-18":
			haveSystem = true
		case "S-1-5-32-544":
			haveAdmins = true
		}
	}
	if !haveUser || !haveSystem || !haveAdmins {
		t.Fatalf("DACL principals: user=%v system=%v administrators=%v", haveUser, haveSystem, haveAdmins)
	}
}

func windowsCurrentUserSID(t *testing.T) string {
	t.Helper()
	token := windows.GetCurrentProcessToken()
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	return user.User.Sid.String()
}

func windowsAllowedSID(t *testing.T, sid *windows.SID) bool {
	t.Helper()
	allowed := map[string]bool{
		windowsCurrentUserSID(t): true,
		"S-1-5-18":               true, // LOCAL SYSTEM
		"S-1-5-32-544":           true, // BUILTIN\Administrators
	}
	return allowed[sid.String()]
}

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

func windowsSameVolume(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err := osStatForVolume(a)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := osStatForVolume(b)
	if err != nil {
		t.Fatal(err)
	}
	return fa == fb
}
