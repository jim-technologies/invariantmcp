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
	lock, err := openRelativeFile(root, ".invariantmcp.lock", windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_OPEN_IF)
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
	return openRelativeFile(root, name, windows.GENERIC_READ, windows.FILE_OPEN)
}

func openRelativeFile(root *os.Root, name string, access, disposition uint32) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	path, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	var attributes windows.OBJECT_ATTRIBUTES
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	attributes.RootDirectory = windows.Handle(dir.Fd())
	attributes.ObjectName = path
	attributes.Attributes = windows.OBJ_CASE_INSENSITIVE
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
