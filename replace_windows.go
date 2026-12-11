package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func replaceDestination(root *os.Root, name string, content []byte, original os.FileInfo) error {
	user, err := windowsUserSID(currentWindowsUserSID)
	if err != nil {
		return err
	}
	return replaceInWindowsDirectory(root.Name(), name, user, content, windowsReplacementOperations(root, name, user, original))
}

func windowsReplacementOperations(root *os.Root, name, user string, original os.FileInfo) windowsDirectoryReplacement {
	return windowsDirectoryReplacement{
		openParent: func() (*os.File, error) { return openWindowsReplacementParent(root) },
		readParent: func(parent *os.File) (windowsFileSecurity, error) {
			if err := checkWindowsDirectory(windows.Handle(parent.Fd())); err != nil {
				return windowsFileSecurity{}, err
			}
			return readWindowsFileSecurity(parent)
		},
		createStage: func(parent *os.File) (*os.File, error) {
			return createWindowsReplacementStage(parent, user)
		},
		verifyStage: func(stage *os.File) error {
			return verifyWindowsStagingDACL(stage, user)
		},
		syncStage:    (*os.File).Sync,
		discardStage: discardWindowsStage,
		withTarget: func(parent *os.File, publish func() error) error {
			return withWindowsReplacementTarget(parent, name, user, original, publish)
		},
		publish: func(stage, parent *os.File) error {
			return publishWindowsStage(stage, parent, name)
		},
	}
}

func openWindowsReplacementParent(root *os.Root) (*os.File, error) {
	original, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	path, err := filepath.Abs(root.Name())
	if err != nil {
		return nil, err
	}
	// Extended-length paths also preserve the name used for the no-follow open.
	if !strings.HasPrefix(path, `\\?\`) {
		if strings.HasPrefix(path, `\\`) {
			path = `\\?\UNC\` + path[2:]
		} else {
			path = `\\?\` + path
		}
	}
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path16, windows.READ_CONTROL|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	if err := checkWindowsDirectory(handle); err != nil {
		windows.CloseHandle(handle)
		return nil, err
	}
	parent := os.NewFile(uintptr(handle), root.Name())
	current, err := parent.Stat()
	if err != nil {
		parent.Close()
		return nil, err
	}
	if !os.SameFile(original, current) {
		parent.Close()
		return nil, fmt.Errorf("directory changed during merge")
	}
	return parent, nil
}

func checkWindowsDirectory(handle windows.Handle) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("expected a directory without a reparse point")
	}
	return nil
}

func createWindowsReplacementStage(parent *os.File, user string) (*os.File, error) {
	name := ".invariantmcp-" + rand.Text()
	dir := windows.Handle(parent.Fd())
	return createWindowsPrivateFile(func() (string, error) { return user, nil }, windows.SecurityDescriptorFromString,
		func() (bool, error) { return windowsVolumeSupportsACLs(dir) },
		func(sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
			security := windows.SecurityAttributes{SecurityDescriptor: sd}
			security.Length = uint32(unsafe.Sizeof(security))
			handle, err := openWindowsRelativeHandle(dir, name, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.DELETE,
				0, windows.FILE_CREATE, &security)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(handle), name), nil
		})
}

func withWindowsReplacementTarget(parent *os.File, name, user string, original os.FileInfo, publish func() error) error {
	var approved string
	err := replaceVerifiedWindowsFile(original, func() (*os.File, error) {
		handle, err := openWindowsRelativeHandle(windows.Handle(parent.Fd()), name, windows.GENERIC_READ, 0,
			windows.FILE_OPEN, nil)
		if err != nil {
			return nil, err
		}
		return regularWindowsFile(handle, name)
	}, func() (string, error) { return user, nil }, func(target *os.File) (windowsDACL, error) {
		security, err := readWindowsFileSecurity(target)
		if err != nil {
			return windowsDACL{}, err
		}
		if err := checkWindowsTargetTrust(security, user); err != nil {
			return windowsDACL{}, err
		}
		approved = security.sddl
		return security.dacl, nil
	}, func(target *os.File) error {
		current, err := readWindowsFileSecurity(target)
		if err != nil {
			return err
		}
		if current.sddl != approved {
			return fmt.Errorf("destination security descriptor changed")
		}
		return publish()
	})
	if err != nil {
		return fmt.Errorf("refuse to replace destination %q: %w", name, err)
	}
	return nil
}

func readWindowsFileSecurity(file *os.File) (windowsFileSecurity, error) {
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return windowsFileSecurity{}, err
	}
	dacl, err := windowsDACLFromDescriptor(sd)
	if err != nil {
		return windowsFileSecurity{}, err
	}
	control, _, err := sd.Control()
	if err != nil {
		return windowsFileSecurity{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return windowsFileSecurity{}, err
	}
	sddl := sd.String()
	if owner == nil || !owner.IsValid() || sddl == "" {
		return windowsFileSecurity{}, fmt.Errorf("cannot snapshot the Windows security descriptor")
	}
	return windowsFileSecurity{owner: owner.String(), protected: control&windows.SE_DACL_PROTECTED != 0, dacl: dacl, sddl: sddl}, nil
}

func verifyWindowsStagingDACL(file *os.File, user string) error {
	security, err := readWindowsFileSecurity(file)
	if err != nil {
		return err
	}
	expected := windowsACE{allow: true, sid: user, mask: windowsFileAllAccess}
	if !security.protected || security.owner != user || len(security.dacl.entries) != 1 || security.dacl.entries[0] != expected {
		return fmt.Errorf("expected an owner-only protected DACL")
	}
	return nil
}

func discardWindowsStage(stage *os.File) error {
	// FILE_DISPOSITION_INFO with DeleteFile set. Cleanup uses the creation
	// handle so it cannot remove an unrelated entry through the staging name.
	disposition := byte(1)
	return windows.SetFileInformationByHandle(windows.Handle(stage.Fd()), windows.FileDispositionInfo, &disposition, 1)
}

func publishWindowsStage(stage, parent *os.File, name string) error {
	type fileRenameInfo struct {
		flags          uint32
		rootDirectory  windows.Handle
		fileNameLength uint32
		fileName       [256]uint16
	}
	utf16Name, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	var info fileRenameInfo
	if len(utf16Name) > len(info.fileName) {
		return fmt.Errorf("Windows destination name is too long")
	}
	info.flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	info.rootDirectory = windows.Handle(parent.Fd())
	info.fileNameLength = uint32((len(utf16Name) - 1) * 2)
	copy(info.fileName[:], utf16Name)
	// An absolute-path fallback would resolve ancestor names again outside
	// the verified parent handle.
	if err := windows.SetFileInformationByHandle(windows.Handle(stage.Fd()), windows.FileRenameInfoEx,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fmt.Errorf("rename Windows replacement file with FileRenameInfoEx: %w", err)
	}
	return nil
}
