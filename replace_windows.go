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

func createDestination(root *destinationDirectory, name string, content []byte) error {
	return replaceDestination(root, name, content, nil)
}

func replaceDestination(root *destinationDirectory, name string, content []byte, original os.FileInfo) error {
	user, err := windowsUserSID(currentWindowsUserSID)
	if err != nil {
		return err
	}
	return replaceInWindowsDirectory(root.path, name, user, content, windowsReplacementOperations(root, name, user, original))
}

func windowsReplacementOperations(root *destinationDirectory, name, user string, original os.FileInfo) windowsDirectoryReplacement[*destinationDirectory] {
	ops := windowsDirectoryReplacement[*destinationDirectory]{
		openParent: func() (*destinationDirectory, error) { return openWindowsReplacementParent(root) },
		readParent: readWindowsParentSecurity,
		createStage: func(parent *destinationDirectory) (*os.File, error) {
			return createWindowsReplacementStage(parent, user)
		},
		verifyStage: func(stage *os.File) error {
			return verifyWindowsStagingDACL(stage, user)
		},
		syncStage:    (*os.File).Sync,
		discardStage: discardWindowsStage,
		publish: func(stage *os.File, parent *destinationDirectory, target *os.File, closeTarget func() error) (bool, error) {
			if target == nil {
				err := renameWindowsStage(stage, parent, name, windows.FileRenameInfo, 0)
				return err == nil, err
			}
			return renameWindowsReplacement(func() error {
				return renameWindowsStage(stage, parent, name, windows.FileRenameInfoEx,
					windows.FILE_RENAME_REPLACE_IF_EXISTS|windows.FILE_RENAME_POSIX_SEMANTICS)
			}, func() (bool, error) {
				return moveWindowsStage(stage, parent, target, closeTarget, name, user)
			})
		},
	}
	if original != nil {
		ops.withTarget = func(parent *destinationDirectory, publish windowsTargetAction) error {
			return withWindowsReplacementTarget(parent, name, user, original, publish)
		}
	}
	return ops
}

func readWindowsParentSecurity(parent *destinationDirectory) (windowsFileSecurity, error) {
	if err := checkWindowsDirectory(parent.handle); err != nil {
		return windowsFileSecurity{}, err
	}
	return readWindowsHandleSecurity(parent.handle)
}

func openWindowsReplacementParent(root *destinationDirectory) (*destinationDirectory, error) {
	parent, err := openWindowsPinnedDirectory(root.path, root.closeHandle)
	if err != nil {
		return nil, err
	}
	same, err := sameWindowsDirectory(root.handle, parent.handle)
	if err == nil && !same {
		err = fmt.Errorf("directory changed during merge")
	}
	if err != nil {
		joinCloseError(&err, "close Windows directory", parent.Close())
		return nil, err
	}
	return parent, nil
}

func openWindowsPinnedDirectory(path string, closeHandle func(windows.Handle) error) (*destinationDirectory, error) {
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
		joinCloseError(&err, "close Windows directory", closeHandle(handle))
		return nil, fmt.Errorf("verify Windows directory %q: %w", path, err)
	}
	return &destinationDirectory{handle: handle, path: path, closeHandle: closeHandle}, nil
}

func sameWindowsDirectory(first, second windows.Handle) (bool, error) {
	var before, after windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(first, &before); err != nil {
		return false, err
	}
	if err := windows.GetFileInformationByHandle(second, &after); err != nil {
		return false, err
	}
	return before.VolumeSerialNumber == after.VolumeSerialNumber &&
		before.FileIndexHigh == after.FileIndexHigh && before.FileIndexLow == after.FileIndexLow, nil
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

func createWindowsReplacementStage(parent *destinationDirectory, user string) (*os.File, error) {
	// MoveFileEx must be able to take DELETE access on the staging name.
	return createWindowsPrivateRelativeFile(parent, ".invariantmcp-"+rand.Text(), user,
		windows.GENERIC_WRITE|windows.READ_CONTROL|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_CREATE)
}

func withWindowsReplacementTarget(parent *destinationDirectory, name, user string, original os.FileInfo, publish windowsTargetAction) error {
	var approved string
	err := replaceVerifiedWindowsFile(original, func() (*os.File, error) {
		handle, err := openWindowsRelativeHandle(parent.handle, name, windows.GENERIC_READ, 0,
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
	}, func(target *os.File, closeTarget func() error) error {
		current, err := readWindowsFileSecurity(target)
		if err != nil {
			return err
		}
		if current.sddl != approved {
			return fmt.Errorf("destination security descriptor changed")
		}
		return publish(target, closeTarget)
	})
	if err != nil {
		return fmt.Errorf("refuse to replace destination %q: %w", name, err)
	}
	return nil
}

func readWindowsFileSecurity(file *os.File) (windowsFileSecurity, error) {
	return readWindowsHandleSecurity(windows.Handle(file.Fd()))
}

func readWindowsHandleSecurity(handle windows.Handle) (windowsFileSecurity, error) {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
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

func renameWindowsStage(stage *os.File, parent *destinationDirectory, name string, class, flags uint32) error {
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
	info.flags = flags
	info.rootDirectory = parent.handle
	info.fileNameLength = uint32((len(utf16Name) - 1) * 2)
	copy(info.fileName[:], utf16Name)
	if err := windows.SetFileInformationByHandle(windows.Handle(stage.Fd()), class,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fmt.Errorf("rename Windows replacement file: %w", err)
	}
	return nil
}

func moveWindowsStage(stage *os.File, parent *destinationDirectory, target *os.File, closeTarget func() error, name, user string) (published bool, err error) {
	// MoveFileEx resolves both names. Start at the handle's local volume and
	// keep every directory on the path open without delete sharing. Verify
	// the last directory against the handle used to create the staging file.
	const volumeNameGUID = 1
	path := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(parent.handle, &path[0], uint32(len(path)), volumeNameGUID)
	if err != nil {
		return false, fmt.Errorf("resolve MoveFileEx directory from handle: %w", err)
	}
	if n == 0 || n >= uint32(len(path)) {
		return false, fmt.Errorf("invalid MoveFileEx directory path length")
	}
	directory := windows.UTF16ToString(path[:n])
	volume := filepath.VolumeName(directory)
	if !strings.HasPrefix(strings.ToLower(volume), `\\?\volume{`) || !strings.HasSuffix(volume, "}") {
		return false, fmt.Errorf("MoveFileEx requires a local volume GUID path")
	}
	currentPath := volume + `\`
	components := strings.Split(strings.TrimSuffix(directory[len(volume):], `\`), `\`)
	pinned := make([]*destinationDirectory, 0, len(components))
	defer func() {
		for i := len(pinned) - 1; i >= 0; i-- {
			joinCloseError(&err, "close MoveFileEx directory", pinned[i].Close())
		}
	}()
	for _, component := range components {
		currentPath = filepath.Join(currentPath, component)
		dir, err := openWindowsPinnedDirectory(currentPath, parent.closeHandle)
		if err != nil {
			return false, fmt.Errorf("pin MoveFileEx directory %q: %w", currentPath, err)
		}
		pinned = append(pinned, dir)
		security, err := readWindowsHandleSecurity(dir.handle)
		if err == nil {
			err = checkWindowsMovePath(security, user)
		}
		if err != nil {
			return false, fmt.Errorf("refuse MoveFileEx directory %q: %w", currentPath, err)
		}
	}
	same, err := sameWindowsDirectory(parent.handle, pinned[len(pinned)-1].handle)
	if err != nil {
		return false, err
	}
	if !same {
		return false, fmt.Errorf("MoveFileEx path resolved to a different directory")
	}
	security, err := readWindowsFileSecurity(target)
	if err != nil {
		return false, err
	}
	if !trustedWindowsSID(security.owner, user) {
		return false, fmt.Errorf("refuse MoveFileEx destination: untrusted owner")
	}
	// Classic replacement needs the original target closed. Verify that
	// untrusted principals cannot mutate it during that interval.
	const readAndTraverse = windows.FILE_GENERIC_READ | windows.FILE_TRAVERSE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	if err := checkWindowsAccessTrust(security.dacl, user, ^uint32(readAndTraverse)); err != nil {
		return false, fmt.Errorf("refuse MoveFileEx destination: %w", err)
	}
	from, err := windows.UTF16PtrFromString(filepath.Join(directory, stage.Name()))
	if err != nil {
		return false, err
	}
	to, err := windows.UTF16PtrFromString(filepath.Join(directory, name))
	if err != nil {
		return false, err
	}
	if err := closeTarget(); err != nil {
		return false, err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return false, fmt.Errorf("replace Windows output with MoveFileEx: %w", err)
	}
	return true, nil
}
