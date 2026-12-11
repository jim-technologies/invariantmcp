package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func lockDestination(root *os.Root) (*os.File, error) {
	// Windows byte-range locks require a file. Preserve this inode for later
	// converters so a waiter and a new process always lock the same file.
	lock, err := openPrivateRelativeFile(root, ".invariantmcp.lock", windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_OPEN_IF)
	if err != nil {
		return nil, err
	}
	var rangeStart windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &rangeStart); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func openDestination(root *os.Root, name string) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return openRelativeFile(windows.Handle(dir.Fd()), name, windows.GENERIC_READ, windows.FILE_OPEN, nil)
}

func createPrivateOutput(root *os.Root, name string) (*os.File, error) {
	return openPrivateRelativeFile(root, name, windows.GENERIC_WRITE, windows.FILE_CREATE)
}

func openPrivateRelativeFile(root *os.Root, name string, access, disposition uint32) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	dirHandle := windows.Handle(dir.Fd())
	supportsPersistentACLs := func() (bool, error) {
		var flags uint32
		err := windows.GetVolumeInformationByHandle(dirHandle, nil, 0, nil, nil, &flags, nil, 0)
		return flags&windows.FILE_PERSISTENT_ACLS != 0, err
	}
	return createWindowsPrivateFile(currentWindowsUserSID, windows.SecurityDescriptorFromString, supportsPersistentACLs, func(sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
		security := windows.SecurityAttributes{SecurityDescriptor: sd}
		security.Length = uint32(unsafe.Sizeof(security))
		return openRelativeFile(dirHandle, name, access, disposition, &security)
	})
}

func currentWindowsUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	if user.User.Sid == nil || !user.User.Sid.IsValid() {
		return "", fmt.Errorf("process token has no valid user SID")
	}
	return user.User.Sid.String(), nil
}

func openRelativeFile(dir windows.Handle, name string, access, disposition uint32, security *windows.SecurityAttributes) (*os.File, error) {
	if disposition != windows.FILE_OPEN && (security == nil || security.SecurityDescriptor == nil) {
		return nil, fmt.Errorf("refuse Windows file creation without a security descriptor")
	}
	path, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	var attributes windows.OBJECT_ATTRIBUTES
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	attributes.RootDirectory = dir
	attributes.ObjectName = path
	attributes.Attributes = windows.OBJ_CASE_INSENSITIVE
	if security != nil {
		// NtCreateFile uses OBJECT_ATTRIBUTES for directory-relative opens.
		// Pass the SECURITY_ATTRIBUTES descriptor through at creation time.
		attributes.SecurityDescriptor = security.SecurityDescriptor
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE, &attributes, &status, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		disposition, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	switch err {
	case windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND:
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	case nil:
	default:
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(handle)
		return nil, fmt.Errorf("destination must be a regular file, not a symlink or reparse point")
	}
	return os.NewFile(uintptr(handle), name), nil
}

func replaceDestination(root *os.Root, temp, name string, original os.FileInfo) error {
	if err := recheckWindowsDestination(root, name, original); err != nil {
		return err
	}
	return root.Rename(temp, name)
}

func recheckWindowsDestination(root *os.Root, name string, original os.FileInfo) error {
	file, err := openDestination(root, name)
	if err != nil {
		return fmt.Errorf("recheck destination: %w", err)
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat destination during recheck: %w", err)
	}
	if err := checkDestinationUnchanged(original, current); err != nil {
		return err
	}
	return checkWindowsReplacement(currentWindowsUserSID, func() (windowsDACL, error) {
		sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return windowsDACL{}, err
		}
		return windowsDACLFromDescriptor(sd)
	})
}

func windowsDACLFromDescriptor(sd *windows.SECURITY_DESCRIPTOR) (windowsDACL, error) {
	if sd == nil || !sd.IsValid() {
		return windowsDACL{}, fmt.Errorf("invalid Windows security descriptor")
	}
	control, _, err := sd.Control()
	if err != nil {
		return windowsDACL{}, err
	}
	if control&windows.SE_DACL_PRESENT == 0 {
		return windowsDACL{unrestricted: true}, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return windowsDACL{}, err
	}
	if dacl == nil {
		return windowsDACL{unrestricted: true}, nil
	}
	entries := make([]windowsACE, 0, dacl.AceCount)
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return windowsDACL{}, fmt.Errorf("read Windows ACE %d: %w", index, err)
		}
		entry := windowsACE{
			allow:       ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE,
			inheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
		}
		if entry.allow {
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			entry.sid = sid.String()
			entry.mask = uint32(ace.Mask)
		}
		entries = append(entries, entry)
	}
	return windowsDACL{entries: entries}, nil
}
