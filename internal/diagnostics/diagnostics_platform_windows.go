//go:build windows

package diagnostics

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is FILE_ALL_ACCESS (0x1F01FF): the log custody policy grants
// full control, not merely append access.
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
		return wrap("new_logger", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowedSID(owner, user) {
		return fail("new_logger", errInvalidOptions)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fail("new_logger", errInvalidOptions)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fail("new_logger", errInvalidOptions)
	}
	return checkPrivateDACL(user, dacl)
}

// checkPrivateDACL requires a non-empty protected DACL with only non-inherited
// FILE_ALL_ACCESS allow ACEs for the current user, SYSTEM and Administrators.
// An empty DACL is deny-everyone, not private custody, and is rejected.
func checkPrivateDACL(user *windows.SID, dacl *windows.ACL) error {
	if user == nil || dacl == nil || dacl.AceCount == 0 {
		return fail("new_logger", errInvalidOptions)
	}
	var haveUser, haveSystem, haveAdmins bool
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return wrap("new_logger", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return fail("new_logger", errInvalidOptions)
		}
		if ace.Mask != fileAllAccess {
			return fail("new_logger", errInvalidOptions)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !allowedSID(sid, user) {
			return fail("new_logger", errInvalidOptions)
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
		return fail("new_logger", errInvalidOptions)
	}
	return nil
}

func checkPrivateACLPath(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("new_logger", err)
	}
	return checkPrivateDescriptor(sd)
}

func checkPrivateACLHandle(handle windows.Handle) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("new_logger", err)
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

func checkPrivateLogPath(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 || hasReparsePoint(path) {
		return fail("new_logger", errInvalidOptions)
	}
	if !fi.Mode().IsRegular() {
		return fail("new_logger", errInvalidOptions)
	}
	return checkPrivateACLPath(path)
}

func checkPrivateLogHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("new_logger", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("new_logger", errInvalidOptions)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return wrap("new_logger", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fail("new_logger", errInvalidOptions)
	}
	return checkPrivateACLHandle(windows.Handle(f.Fd()))
}

func applyPrivateLogFile(f *os.File) error {
	sddl, err := privateSDDL()
	if err != nil {
		return wrap("new_logger", err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return wrap("new_logger", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return wrap("new_logger", err)
	}
	if err := windows.SetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return wrap("new_logger", err)
	}
	return nil
}

func openPrivateLog(path string, create bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_APPEND
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	return os.OpenFile(path, flags, 0o600)
}
