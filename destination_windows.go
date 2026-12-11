package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type destinationDirectory struct {
	handle      windows.Handle
	path        string
	closeHandle func(windows.Handle) error
}

func (dir *destinationDirectory) Close() error {
	return dir.closeHandle(dir.handle)
}

func prepareDestinationDirectory(path string) error {
	return prepareWindowsDestinationDirectory(path, windows.CloseHandle)
}

func prepareWindowsDestinationDirectory(path string, closeHandle func(windows.Handle) error) error {
	path, err := windowsDirectoryPath(path)
	if err != nil {
		return err
	}
	return prepareDirectoryComponents(path, func(path string) (*destinationDirectory, error) {
		return openWindowsPinnedDirectory(path, closeHandle)
	}, func(path string) error {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		if err := windows.CreateDirectory(name, nil); err != nil {
			return &os.PathError{Op: "mkdir", Path: path, Err: err}
		}
		return nil
	})
}

func openDestinationDirectory(path string) (*destinationDirectory, error) {
	path, err := windowsDirectoryPath(path)
	if err != nil {
		return nil, err
	}
	return openWindowsPinnedDirectory(path, windows.CloseHandle)
}

func windowsDirectoryPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	// Extended-length paths also preserve the name used for the no-follow open.
	if !strings.HasPrefix(path, `\\?\`) {
		if strings.HasPrefix(path, `\\`) {
			path = `\\?\UNC\` + path[2:]
		} else {
			path = `\\?\` + path
		}
	}
	return path, nil
}

func lockDestination(parent *destinationDirectory) (*os.File, error) {
	// Windows byte-range locks require a file. Preserve this inode for later
	// converters so a waiter and a new process always lock the same file.
	user, err := windowsUserSID(currentWindowsUserSID)
	if err != nil {
		return nil, err
	}
	security, err := readWindowsParentSecurity(parent)
	if err == nil {
		err = checkWindowsParent(security, user)
	}
	if err != nil {
		return nil, err
	}
	lock, err := createWindowsPrivateRelativeFile(parent, ".invariantmcp.lock", user,
		windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF)
	if err != nil {
		return nil, err
	}
	var rangeStart windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &rangeStart); err != nil {
		joinCloseError(&err, "close Windows destination lock", lock.Close())
		return nil, err
	}
	return lock, nil
}

func openDestination(dir *destinationDirectory, name string) (*os.File, error) {
	return openRelativeFile(dir.handle, name, windows.GENERIC_READ, windows.FILE_OPEN, nil)
}

func createWindowsPrivateRelativeFile(dir *destinationDirectory, name, user string, access, share, disposition uint32) (*os.File, error) {
	return createWindowsPrivateFile(func() (string, error) { return user, nil }, windows.SecurityDescriptorFromString, func() (bool, error) {
		return windowsVolumeSupportsACLs(dir.handle)
	}, func(sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
		security := windows.SecurityAttributes{SecurityDescriptor: sd}
		security.Length = uint32(unsafe.Sizeof(security))
		handle, err := openWindowsRelativeHandle(dir.handle, name, access, share, disposition, &security)
		if err != nil {
			return nil, err
		}
		return regularWindowsFile(handle, name)
	})
}

func windowsVolumeSupportsACLs(dir windows.Handle) (bool, error) {
	var flags uint32
	err := windows.GetVolumeInformationByHandle(dir, nil, 0, nil, nil, &flags, nil, 0)
	return flags&windows.FILE_PERSISTENT_ACLS != 0, err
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
	handle, err := openWindowsRelativeHandle(dir, name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, disposition, security)
	if err != nil {
		return nil, err
	}
	return regularWindowsFile(handle, name)
}

func openWindowsRelativeHandle(dir windows.Handle, name string, access, share, disposition uint32, security *windows.SecurityAttributes) (windows.Handle, error) {
	if disposition != windows.FILE_OPEN && (security == nil || security.SecurityDescriptor == nil) {
		return windows.InvalidHandle, fmt.Errorf("refuse Windows file creation without a security descriptor")
	}
	path, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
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
		windows.FILE_ATTRIBUTE_NORMAL, share,
		disposition, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	switch err {
	case windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND:
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	case nil:
	default:
		return windows.InvalidHandle, err
	}
	return handle, nil
}

func regularWindowsFile(handle windows.Handle, name string) (*os.File, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		joinCloseError(&err, "close Windows file", windows.CloseHandle(handle))
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		err := fmt.Errorf("destination must be a regular file, not a symlink or reparse point")
		joinCloseError(&err, "close Windows file", windows.CloseHandle(handle))
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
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
			deny:        ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE,
			inheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
			inherited:   ace.Header.AceFlags&windows.INHERITED_ACE != 0,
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
