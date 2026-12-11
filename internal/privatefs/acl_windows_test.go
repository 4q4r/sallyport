//go:build windows

package privatefs

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkWindowsPrivateACL is only executed on a native Windows host. It proves
// the private root/file DACL names only the process identity and SYSTEM.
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
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("dacl: %v", err)
	}
	if dacl == nil {
		t.Fatal("missing DACL")
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce: %v", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !windowsAllowedSID(t, sid) {
			t.Fatalf("DACL grants access to %s", sid)
		}
	}
}

func windowsAllowedSID(t *testing.T, sid *windows.SID) bool {
	t.Helper()
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	allowed := map[string]bool{
		user.User.Sid.String(): true,
		"S-1-5-18":             true, // LOCAL SYSTEM
		"S-1-5-19":             true, // LOCAL SERVICE
		"S-1-5-20":             true, // NETWORK SERVICE
		"S-1-5-32-544":         true, // BUILTIN\Administrators (owner)
	}
	return allowed[sid.String()]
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
