package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ktm                  = windows.NewLazySystemDLL("ktmw32.dll")
	createTransaction    = ktm.NewProc("CreateTransaction")
	commitTransaction    = ktm.NewProc("CommitTransaction")
	createFileTransacted = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateFileTransactedW")
)

func replaceDestination(root *os.Root, name string, content []byte, original os.FileInfo) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	dirInfo, err := dir.Stat()
	if err != nil {
		return err
	}
	path, err := windowsVolumePath(windows.Handle(dir.Fd()))
	if err != nil {
		return fmt.Errorf("resolve Windows destination directory: %w", err)
	}

	// FileRenameInfo only accepts a source handle and a destination name.
	// Use TxF to remove the verified destination by handle and publish the
	// source to the freed name in one commit. Closing an uncommitted
	// transaction rolls back both namespace changes.
	tx, err := beginWindowsFileTransaction()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(tx)

	tempPath := filepath.Join(path, ".invariantmcp-"+rand.Text())
	stage, err := createWindowsPrivateFile(currentWindowsUserSID, windows.SecurityDescriptorFromString,
		func() (bool, error) {
			return windowsVolumeSupportsACLs(windows.Handle(dir.Fd()))
		},
		func(sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
			security := windows.SecurityAttributes{SecurityDescriptor: sd}
			security.Length = uint32(unsafe.Sizeof(security))
			file, err := openTransactedFile(tx, tempPath, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.DELETE,
				0, windows.CREATE_NEW, 0, &security)
			if err != nil {
				return nil, err
			}
			return regularWindowsFile(file, tempPath)
		})
	if err != nil {
		return err
	}
	defer stage.Close()

	// Creating the transacted file pins all ancestors against rename. Verify
	// the pinned directory before opening the destination or writing data.
	anchorHandle, err := openTransactedFile(tx, path, windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if err != nil {
		return fmt.Errorf("verify Windows replacement directory: %w", err)
	}
	anchor := os.NewFile(uintptr(anchorHandle), path)
	defer anchor.Close()
	anchorInfo, err := anchor.Stat()
	if err != nil {
		return fmt.Errorf("stat Windows replacement directory: %w", err)
	}
	if !anchorInfo.IsDir() || !os.SameFile(dirInfo, anchorInfo) {
		return fmt.Errorf("Windows replacement directory changed")
	}
	if err := verifyWindowsStagingDACL(stage); err != nil {
		return fmt.Errorf("verify protected Windows replacement file: %w", err)
	}
	if _, err := stage.Write(content); err != nil {
		return fmt.Errorf("write Windows replacement file: %w", err)
	}
	targetPath := filepath.Join(path, name)
	err = replaceVerifiedWindowsFile(original, func() (*os.File, error) {
		return openWindowsReplacementTarget(tx, targetPath)
	}, currentWindowsUserSID, readWindowsFileDACL, func(verified *os.File) error {
		// Close schedules deletion of this exact file in the transaction.
		if err := verified.Close(); err != nil {
			return fmt.Errorf("retire verified Windows destination: %w", err)
		}
		return publishWindowsStage(stage, anchor, name)
	})
	if err != nil {
		return fmt.Errorf("refuse to replace destination: %w", err)
	}
	if err := stage.Close(); err != nil {
		return fmt.Errorf("close Windows replacement file: %w", err)
	}
	if err := anchor.Close(); err != nil {
		return fmt.Errorf("close Windows replacement directory: %w", err)
	}
	if ok, _, err := commitTransaction.Call(uintptr(tx)); ok == 0 {
		return fmt.Errorf("commit Windows file replacement: %w", err)
	}
	return nil
}

func beginWindowsFileTransaction() (windows.Handle, error) {
	if err := createTransaction.Find(); err != nil {
		return windows.InvalidHandle, fmt.Errorf("load Windows file transaction support: %w", err)
	}
	if err := commitTransaction.Find(); err != nil {
		return windows.InvalidHandle, fmt.Errorf("load Windows file transaction support: %w", err)
	}
	handle, _, callErr := createTransaction.Call(0, 0, 0, 0, 0, 0, 0)
	tx := windows.Handle(handle)
	if tx == windows.InvalidHandle {
		return tx, fmt.Errorf("begin Windows file replacement transaction: %w", callErr)
	}
	return tx, nil
}

func openWindowsReplacementTarget(tx windows.Handle, path string) (*os.File, error) {
	// Open as a transacted writer to exclude outside changes to the file
	// during the check and publish. Share flags alone do not exclude
	// metadata-only access such as WRITE_DAC.
	handle, err := openTransactedFile(tx, path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE,
		0, windows.OPEN_EXISTING, windows.FILE_FLAG_DELETE_ON_CLOSE, nil)
	if err != nil {
		return nil, err
	}
	return regularWindowsFile(handle, path)
}

func windowsVolumePath(dir windows.Handle) (string, error) {
	const volumeNameGUID = 1
	buffer := make([]uint16, 256)
	for {
		length, err := windows.GetFinalPathNameByHandle(dir, &buffer[0], uint32(len(buffer)), volumeNameGUID)
		if err != nil {
			return "", err
		}
		if int(length) < len(buffer) {
			return windows.UTF16ToString(buffer[:length]), nil
		}
		buffer = make([]uint16, length)
	}
}

func openTransactedFile(tx windows.Handle, path string, access, share, disposition, flags uint32, security *windows.SecurityAttributes) (windows.Handle, error) {
	if disposition != windows.OPEN_EXISTING && (security == nil || security.SecurityDescriptor == nil) {
		return windows.InvalidHandle, fmt.Errorf("refuse Windows file creation without a security descriptor")
	}
	if err := createFileTransacted.Find(); err != nil {
		return windows.InvalidHandle, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	handle, _, callErr := createFileTransacted.Call(uintptr(unsafe.Pointer(name)), uintptr(access), uintptr(share),
		uintptr(unsafe.Pointer(security)), uintptr(disposition), uintptr(flags|windows.FILE_FLAG_OPEN_REPARSE_POINT),
		0, uintptr(tx), 0, 0)
	if windows.Handle(handle) == windows.InvalidHandle {
		return windows.InvalidHandle, callErr
	}
	return windows.Handle(handle), nil
}

func readWindowsFileDACL(file *os.File) (windowsDACL, error) {
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return windowsDACL{}, err
	}
	return windowsDACLFromDescriptor(sd)
}

func verifyWindowsStagingDACL(file *os.File) error {
	sid, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, err := windowsDACLFromDescriptor(sd)
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	expected := windowsACE{allow: true, sid: sid, mask: windowsFileAllAccess}
	if control&windows.SE_DACL_PROTECTED == 0 || owner == nil || owner.String() != sid ||
		len(dacl.entries) != 1 || dacl.entries[0] != expected {
		return fmt.Errorf("expected an owner-only protected DACL")
	}
	return nil
}

func publishWindowsStage(stage, dir *os.File, name string) error {
	type fileRenameInfo struct {
		replaceIfExists uint32
		rootDirectory   windows.Handle
		fileNameLength  uint32
		fileName        [256]uint16 // A Windows file name is at most 255 UTF-16 units.
	}
	utf16Name, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	var info fileRenameInfo
	if len(utf16Name) > len(info.fileName) {
		return fmt.Errorf("Windows destination name is too long")
	}
	info.rootDirectory = windows.Handle(dir.Fd())
	info.fileNameLength = uint32((len(utf16Name) - 1) * 2)
	copy(info.fileName[:], utf16Name)
	if err := windows.SetFileInformationByHandle(windows.Handle(stage.Fd()), windows.FileRenameInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return fmt.Errorf("rename Windows replacement file: %w", err)
	}
	return nil
}
