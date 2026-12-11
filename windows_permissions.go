package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
)

// FILE_ALL_ACCESS, the access mask denoted by FA in SDDL.
const windowsFileAllAccess = 0x001f01ff

// Keep creation behind the SID and descriptor checks so neither failure can
// reach the filesystem with default security attributes.
func createWindowsPrivateFile[D comparable](
	lookupSID func() (string, error),
	parseDescriptor func(string) (D, error),
	supportsPersistentACLs func() (bool, error),
	create func(D) (*os.File, error),
) (*os.File, error) {
	sid, err := windowsUserSID(lookupSID)
	if err != nil {
		return nil, err
	}
	descriptor, err := parseDescriptor("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("construct Windows private file security descriptor: %w", err)
	}
	var zero D
	if descriptor == zero {
		return nil, fmt.Errorf("construct Windows private file security descriptor: empty descriptor")
	}
	supported, err := supportsPersistentACLs()
	if err != nil {
		return nil, fmt.Errorf("check Windows filesystem ACL support: %w", err)
	}
	if !supported {
		return nil, fmt.Errorf("Windows filesystem does not support persistent ACLs")
	}
	file, err := create(descriptor)
	if err != nil {
		return nil, fmt.Errorf("create file with a protected Windows DACL: %w", err)
	}
	if file == nil {
		return nil, fmt.Errorf("create file with a protected Windows DACL: no file handle")
	}
	return file, nil
}

func windowsUserSID(lookup func() (string, error)) (string, error) {
	sid, err := lookup()
	if err != nil {
		return "", fmt.Errorf("look up current Windows user SID: %w", err)
	}
	if sid == "" {
		return "", fmt.Errorf("look up current Windows user SID: empty SID")
	}
	return sid, nil
}

type windowsDACL struct {
	unrestricted bool
	entries      []windowsACE
}

type windowsACE struct {
	allow       bool
	deny        bool
	inheritOnly bool
	inherited   bool
	sid         string
	mask        uint32
}

type windowsFileSecurity struct {
	owner     string
	protected bool
	dacl      windowsDACL
	sddl      string
}

func trustedWindowsSID(sid, user string) bool {
	return sid != "" && (sid == user || sid == "S-1-5-18" || sid == "S-1-5-32-544")
}

func checkWindowsParent(security windowsFileSecurity, user string) error {
	if !security.protected || !trustedWindowsSID(security.owner, user) {
		return fmt.Errorf("expected a trusted owner and a protected DACL")
	}
	return checkWindowsAccessTrust(security.dacl, user, ^uint32(0))
}

func checkWindowsTargetTrust(security windowsFileSecurity, user string) error {
	if !trustedWindowsSID(security.owner, user) {
		return fmt.Errorf("the destination has an untrusted owner")
	}
	// Data writers and deleters conflict with the open. ACL-only handles
	// do not participate in that share check.
	const aclAndOwnerWrite = 0x00040000 | 0x00080000 | 0x10000000 // WRITE_DAC, WRITE_OWNER, GENERIC_ALL
	return checkWindowsAccessTrust(security.dacl, user, aclAndOwnerWrite)
}

func checkWindowsAccessTrust(dacl windowsDACL, user string, forbidden uint32) error {
	if dacl.unrestricted {
		return fmt.Errorf("the DACL grants unrestricted access")
	}
	for _, entry := range dacl.entries {
		if !entry.allow && !entry.deny {
			return fmt.Errorf("the DACL contains an unsupported ACE type")
		}
		if entry.allow && entry.mask&forbidden != 0 && !trustedWindowsSID(entry.sid, user) {
			return fmt.Errorf("the DACL grants access to %s", entry.sid)
		}
	}
	return nil
}

func checkWindowsMovePath(security windowsFileSecurity, user string) error {
	if !trustedWindowsSID(security.owner, user) {
		return fmt.Errorf("directory has an untrusted owner")
	}
	// FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, FILE_DELETE_CHILD, WRITE_DAC,
	// WRITE_OWNER, GENERIC_WRITE and GENERIC_ALL can affect the pinned path.
	const pathMutation = 0x100 | 0x10 | 0x40 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
	security.dacl.entries = slices.DeleteFunc(slices.Clone(security.dacl.entries), func(entry windowsACE) bool {
		return entry.inheritOnly && (entry.allow || entry.deny)
	})
	return checkWindowsAccessTrust(security.dacl, user, pathMutation)
}

type windowsTargetAction func(target *os.File, closeTarget func() error) error

type windowsDirectoryReplacement[Parent interface{ Close() error }] struct {
	openParent   func() (Parent, error)
	readParent   func(Parent) (windowsFileSecurity, error)
	createStage  func(Parent) (*os.File, error)
	verifyStage  func(*os.File) error
	syncStage    func(*os.File) error
	discardStage func(*os.File) error
	withTarget   func(Parent, windowsTargetAction) error
	publish      func(stage *os.File, parent Parent, target *os.File, closeTarget func() error) (bool, error)
}

func replaceInWindowsDirectory[Parent interface{ Close() error }](directory, name, user string, content []byte, ops windowsDirectoryReplacement[Parent]) (err error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/:\x00") {
		return fmt.Errorf("invalid Windows replacement file name %q", name)
	}
	parent, err := ops.openParent()
	if err != nil {
		return fmt.Errorf("refuse Windows replacement in directory %q: %w", directory, err)
	}
	var published bool
	defer func() {
		joinCloseError(&err, "close Windows replacement directory", parent.Close())
		if err != nil && published {
			err = fmt.Errorf("Windows output was published: %w", err)
		}
	}()
	readParent := func() (windowsFileSecurity, error) {
		security, err := ops.readParent(parent)
		if err == nil {
			err = checkWindowsParent(security, user)
		}
		if err != nil {
			return windowsFileSecurity{}, fmt.Errorf("refuse Windows replacement in directory %q: %w", directory, err)
		}
		return security, nil
	}
	approved, err := readParent()
	if err != nil {
		return err
	}
	stage, err := ops.createStage(parent)
	if err != nil {
		return err
	}
	defer func() {
		if !published {
			if cleanupErr := ops.discardStage(stage); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("discard Windows replacement file: %w", cleanupErr))
			}
		}
		joinCloseError(&err, "close Windows replacement file", stage.Close())
	}()
	if err := ops.verifyStage(stage); err != nil {
		return fmt.Errorf("verify protected Windows replacement file: %w", err)
	}
	if _, err := stage.Write(content); err != nil {
		return fmt.Errorf("write Windows replacement file: %w", err)
	}
	if err := ops.syncStage(stage); err != nil {
		return fmt.Errorf("flush Windows replacement file: %w", err)
	}
	publish := func(target *os.File, closeTarget func() error) error {
		current, err := readParent()
		if err != nil {
			return err
		}
		if approved.sddl != current.sddl {
			return fmt.Errorf("refuse Windows replacement in directory %q: security descriptor changed", directory)
		}
		published, err = ops.publish(stage, parent, target, closeTarget)
		return err
	}
	if ops.withTarget == nil {
		return publish(nil, nil)
	}
	return ops.withTarget(parent, publish)
}

func replaceVerifiedWindowsFile(
	original os.FileInfo,
	open func() (*os.File, error),
	lookupSID func() (string, error),
	readDACL func(*os.File) (windowsDACL, error),
	replace windowsTargetAction,
) (err error) {
	file, err := open()
	if err != nil {
		return fmt.Errorf("recheck destination: %w", err)
	}
	closeTarget := func() error {
		if file == nil {
			return nil
		}
		closeErr := file.Close()
		file = nil
		if closeErr != nil {
			return fmt.Errorf("close Windows destination: %w", closeErr)
		}
		return nil
	}
	defer func() {
		if closeErr := closeTarget(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	current, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat destination during recheck: %w", err)
	}
	if err := checkDestinationUnchanged(original, current); err != nil {
		return err
	}
	err = checkWindowsReplacement(lookupSID, func() (windowsDACL, error) {
		return readDACL(file)
	})
	if err != nil {
		return err
	}
	return replace(file, closeTarget)
}

func renameWindowsReplacement(renameEx func() error, moveFile func() (bool, error)) (bool, error) {
	err := renameEx()
	if err == nil {
		return true, nil
	}
	switch {
	// Win32 errors for an unsupported function, operation, or information class.
	case errors.Is(err, syscall.Errno(1)), // ERROR_INVALID_FUNCTION
		errors.Is(err, syscall.Errno(50)),  // ERROR_NOT_SUPPORTED
		errors.Is(err, syscall.Errno(87)),  // ERROR_INVALID_PARAMETER
		errors.Is(err, syscall.Errno(120)), // ERROR_CALL_NOT_IMPLEMENTED
		errors.Is(err, syscall.Errno(124)): // ERROR_INVALID_LEVEL
		published, moveErr := moveFile()
		if moveErr != nil {
			return published, errors.Join(err, moveErr)
		}
		return published, nil
	default:
		return false, err
	}
}

func checkWindowsReplacement(lookupSID func() (string, error), readDACL func() (windowsDACL, error)) error {
	sid, err := windowsUserSID(lookupSID)
	if err != nil {
		return err
	}
	dacl, err := readDACL()
	if err != nil {
		return fmt.Errorf("read destination Windows DACL: %w", err)
	}
	if dacl.unrestricted {
		return nil
	}
	// Require the user SID itself to have the rights the new DACL grants.
	// Group membership can differ between tokens for the same SID. Walk in
	// access-check order and refuse any potentially restrictive ACE before the
	// user has full access, including deny and unrecognized ACE types.
	var granted uint32
	for _, entry := range dacl.entries {
		if entry.inheritOnly {
			continue
		}
		if !entry.allow {
			break
		}
		if entry.sid == sid {
			granted |= entry.mask
			if granted&windowsFileAllAccess == windowsFileAllAccess {
				return nil
			}
		}
	}
	return fmt.Errorf("refuse to replace destination: its Windows DACL does not establish full access for the current user SID")
}
