//go:build windows

package credential

import (
	"errors"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var waitNamedPipeProc = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

// fileAllAccess is FILE_ALL_ACCESS (0x1F01FF): the source custody policy grants
// full control, not merely read access.
const fileAllAccess windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF

func currentUserSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func privateSDDL() (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}
	return "D:P(A;;FA;;;" + sid.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)", nil
}

func allowedSID(sid, user *windows.SID) bool {
	if sid == nil || user == nil {
		return false
	}
	switch sid.String() {
	case user.String(), "S-1-5-18", "S-1-5-32-544":
		return true
	default:
		return false
	}
}

func checkPrivateDescriptor(sd *windows.SECURITY_DESCRIPTOR) error {
	user, err := currentUserSID()
	if err != nil {
		return wrap("read_source", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowedSID(owner, user) {
		return fail("read_source", errInvalidSource)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fail("read_source", errInvalidSource)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fail("read_source", errInvalidSource)
	}
	return checkPrivateDACL(user, dacl)
}

// checkPrivateDACL requires a non-empty protected DACL with only non-inherited
// FILE_ALL_ACCESS allow ACEs for the current user, SYSTEM and Administrators.
// An empty DACL is deny-everyone, not private custody, and is rejected.
func checkPrivateDACL(user *windows.SID, dacl *windows.ACL) error {
	if user == nil || dacl == nil || dacl.AceCount == 0 {
		return fail("read_source", errInvalidSource)
	}
	var haveUser, haveSystem, haveAdmins bool
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return wrap("read_source", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return fail("read_source", errInvalidSource)
		}
		if ace.Mask != fileAllAccess {
			return fail("read_source", errInvalidSource)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !allowedSID(sid, user) {
			return fail("read_source", errInvalidSource)
		}
		switch sid.String() {
		case user.String():
			haveUser = true
		case "S-1-5-18":
			haveSystem = true
		case "S-1-5-32-544":
			haveAdmins = true
		}
	}
	if !haveUser || !haveSystem || !haveAdmins {
		return fail("read_source", errInvalidSource)
	}
	return nil
}

func checkPrivateACLPath(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("read_source", err)
	}
	return checkPrivateDescriptor(sd)
}

func checkPrivateACLHandle(handle windows.Handle) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("read_source", err)
	}
	return checkPrivateDescriptor(sd)
}

func hasReparsePoint(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return true
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func checkPrivateSource(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 || hasReparsePoint(path) {
		return fail("read_source", errInvalidSource)
	}
	if !fi.Mode().IsRegular() {
		return fail("read_source", errInvalidSource)
	}
	return checkPrivateACLPath(path)
}

func checkPrivateSourceHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("read_source", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("read_source", errInvalidSource)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return wrap("read_source", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fail("read_source", errInvalidSource)
	}
	return checkPrivateACLHandle(windows.Handle(f.Fd()))
}

func openPrivateSource(path string) (*os.File, error) {
	return os.Open(path)
}

func validateAgentEndpoint(endpoint string) error {
	const prefix = `\\.\pipe\`
	lower := strings.ToLower(endpoint)
	if !strings.HasPrefix(lower, prefix) || len(lower) == len(prefix) {
		return fail("agent", errAgentEndpoint)
	}
	p, err := windows.UTF16PtrFromString(endpoint)
	if err != nil {
		return fail("agent", errAgentEndpoint)
	}
	result, _, callErr := waitNamedPipeProc.Call(uintptr(unsafe.Pointer(p)), 0)
	if result != 0 {
		return nil
	}
	if callErr != nil {
		if errors.Is(callErr, windows.ERROR_SEM_TIMEOUT) || errors.Is(callErr, windows.ERROR_PIPE_BUSY) {
			return nil
		}
	}
	return wrap("agent", errAgentEndpoint)
}
