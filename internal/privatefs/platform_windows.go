//go:build windows

package privatefs

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/4q4r/sallyport/internal/contract"
)

var replaceFileWProc = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

// fileAllAccess is FILE_ALL_ACCESS (0x1F01FF): the private custody policy
// grants full control, not merely read or write access.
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

func allowedSID(sid *windows.SID, user *windows.SID) bool {
	if sid == nil {
		return false
	}
	switch sid.String() {
	case user.String(), "S-1-5-18", "S-1-5-32-544": // current user, SYSTEM, Administrators
		return true
	default:
		return false
	}
}

func checkPrivateSecurityDescriptor(sd *windows.SECURITY_DESCRIPTOR) error {
	user, err := currentUserSID()
	if err != nil {
		return wrap("private", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowedSID(owner, user) {
		return fail("private", errNotPrivate)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fail("private", errNotPrivate)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fail("private", errNotPrivate)
	}
	return checkPrivateDACL(user, dacl)
}

// checkPrivateDACL enforces the full-control custody policy: a non-empty
// protected DACL containing only non-inherited allow ACEs with FILE_ALL_ACCESS
// for the current user, SYSTEM and Administrators. An empty DACL denies even
// the owner and is rejected; so is a deny-only or narrower DACL.
func checkPrivateDACL(user *windows.SID, dacl *windows.ACL) error {
	if user == nil || dacl == nil || dacl.AceCount == 0 {
		return fail("private", errNotPrivate)
	}
	var haveUser, haveSystem, haveAdmins bool
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return wrap("private", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fail("private", errNotPrivate)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return fail("private", errNotPrivate)
		}
		if ace.Mask != fileAllAccess {
			return fail("private", errNotPrivate)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !allowedSID(sid, user) {
			return fail("private", errNotPrivate)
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
		return fail("private", errNotPrivate)
	}
	return nil
}

func checkPrivateACL(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("private", err)
	}
	return checkPrivateSecurityDescriptor(sd)
}

func checkPrivateACLHandle(handle windows.Handle) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return wrap("private", err)
	}
	return checkPrivateSecurityDescriptor(sd)
}

func applyPrivateACLPath(path string) error {
	sddl, err := privateSDDL()
	if err != nil {
		return wrap("private", err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return wrap("private", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return wrap("private", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return wrap("private", err)
	}
	return nil
}

func applyPrivateACLHandle(handle windows.Handle) error {
	sddl, err := privateSDDL()
	if err != nil {
		return wrap("private", err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return wrap("private", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return wrap("private", err)
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return wrap("private", err)
	}
	return nil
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

func checkPrivatePath(path string, fi os.FileInfo, dir bool) error {
	if fi.Mode()&os.ModeSymlink != 0 || hasReparsePoint(path) {
		return fail("private", errSymlink)
	}
	if dir && !fi.IsDir() {
		return fail("private", errNotDirectory)
	}
	if !dir && !fi.Mode().IsRegular() {
		return fail("private", errNotRegular)
	}
	return checkPrivateACL(path)
}

func checkPrivateFileHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("private", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("private", errNotRegular)
	}
	return checkPrivateACLHandle(windows.Handle(f.Fd()))
}

func applyPrivatePermissions(path string, dir bool) error {
	if dir && hasReparsePoint(path) {
		return fail("private", errSymlink)
	}
	return applyPrivateACLPath(path)
}

func applyPrivateFile(f *os.File) error {
	return applyPrivateACLHandle(windows.Handle(f.Fd()))
}

func chmodStage(*os.Root, string, os.FileMode) error { return nil }

func osStatForVolume(path string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(p,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return 0, err
	}
	return info.VolumeSerialNumber, nil
}

func sameVolume(stageDir, destinationDir string) error {
	a, err := osStatForVolume(stageDir)
	if err != nil {
		return wrap("prepare", err)
	}
	b, err := osStatForVolume(destinationDir)
	if err != nil {
		return wrap("prepare", err)
	}
	if a != b {
		return fail("prepare", errCrossVolume)
	}
	return nil
}

func defaultAtomicFilesystemOK(destinationDir string) error {
	// Resolve the volume that actually contains the destination. A drive letter
	// alone describes the volume root, not a mounted share or nested mount, so
	// C:\mnt\share\dest must be judged by the volume mounted at C:\mnt\share.
	name, err := windows.UTF16PtrFromString(destinationDir)
	if err != nil {
		return err
	}
	var volumePath [windows.MAX_PATH + 1]uint16
	if err := windows.GetVolumePathName(name, &volumePath[0], uint32(len(volumePath))); err != nil {
		return err
	}
	mountPoint := windows.UTF16ToString(volumePath[:])
	if mountPoint == "" {
		return errUnsupportedFS
	}
	mountPtr, err := windows.UTF16PtrFromString(mountPoint)
	if err != nil {
		return err
	}
	remote := windows.GetDriveType(mountPtr) == windows.DRIVE_REMOTE
	var fsName [windows.MAX_PATH + 1]uint16
	if err := windows.GetVolumeInformation(mountPtr, nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))); err != nil {
		return err
	}
	return volumePolicy(remote, windows.UTF16ToString(fsName[:]))
}

// platformProbeRenameNoReplace is unnecessary on Windows: ReplaceFileW and
// MoveFileEx (without MOVEFILE_REPLACE_EXISTING) provide the replacement
// semantics, and the capability check inspects the resolved volume.
func platformProbeRenameNoReplace(string) error { return nil }

func replaceFileW(replaced, replacement string) error {
	replacedPtr, err := windows.UTF16PtrFromString(replaced)
	if err != nil {
		return err
	}
	replacementPtr, err := windows.UTF16PtrFromString(replacement)
	if err != nil {
		return err
	}
	result, _, callErr := replaceFileWProc.Call(
		uintptr(unsafe.Pointer(replacedPtr)),
		uintptr(unsafe.Pointer(replacementPtr)),
		0,
		1, // REPLACEFILE_WRITE_THROUGH
		0,
		0,
	)
	if result != 0 {
		return nil
	}
	if callErr != nil && callErr != windows.ERROR_SUCCESS {
		return callErr
	}
	return errors.New("ReplaceFileW failed")
}

func defaultCommitReplace(stage, destination string, destExists bool) (contract.CommitOutcome, error) {
	if destExists {
		if err := replaceFileW(destination, stage); err != nil {
			// 1176 and 1177 are ambiguous (1176 deletes the replaced file when
			// no backup name is supplied); the caller retains the stage.
			return classifyReplaceFailure(err), wrap("commit", err)
		}
		return outcomeCommitted, nil
	}
	stagePtr, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		return outcomeFailed, wrap("commit", err)
	}
	destinationPtr, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return outcomeFailed, wrap("commit", err)
	}
	if err := windows.MoveFileEx(stagePtr, destinationPtr, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return outcomeFailed, wrap("commit", err)
	}
	return outcomeCommitted, nil
}

func isDirectoryNotEmpty(err error) bool {
	return errors.Is(err, windows.ERROR_DIR_NOT_EMPTY)
}
