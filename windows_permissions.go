package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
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
	// FILE_GENERIC_READ, GENERIC_READ, GENERIC_EXECUTE and FILE_TRAVERSE.
	const readAndTraverse = 0x001200a9 | 0x80000000 | 0x20000000
	return checkWindowsWriteTrust(security.dacl, user, ^uint32(readAndTraverse))
}

func checkWindowsTargetTrust(security windowsFileSecurity, user string) error {
	if !trustedWindowsSID(security.owner, user) {
		return fmt.Errorf("the destination has an untrusted owner")
	}
	// Data writers and deleters conflict with the open. ACL-only handles
	// do not participate in that share check.
	const aclAndOwnerWrite = 0x00040000 | 0x00080000 | 0x10000000 // WRITE_DAC, WRITE_OWNER, GENERIC_ALL
	return checkWindowsWriteTrust(security.dacl, user, aclAndOwnerWrite)
}

func checkWindowsWriteTrust(dacl windowsDACL, user string, forbidden uint32) error {
	if dacl.unrestricted {
		return fmt.Errorf("the DACL grants unrestricted access")
	}
	for _, entry := range dacl.entries {
		if !entry.allow && !entry.deny {
			return fmt.Errorf("the DACL contains an unsupported ACE type")
		}
		if entry.allow && entry.mask&forbidden != 0 && !trustedWindowsSID(entry.sid, user) {
			return fmt.Errorf("the DACL grants mutation rights to %s", entry.sid)
		}
	}
	return nil
}

type windowsDirectoryReplacement struct {
	openParent   func() (*os.File, error)
	readParent   func(*os.File) (windowsFileSecurity, error)
	createStage  func(*os.File) (*os.File, error)
	verifyStage  func(*os.File) error
	syncStage    func(*os.File) error
	discardStage func(*os.File) error
	withTarget   func(*os.File, func() error) error
	publish      func(stage, parent *os.File) error
}

func replaceInWindowsDirectory(directory, name, user string, content []byte, ops windowsDirectoryReplacement) (err error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/:\x00") {
		return fmt.Errorf("invalid Windows replacement file name %q", name)
	}
	parent, err := ops.openParent()
	if err != nil {
		return fmt.Errorf("refuse Windows replacement in directory %q: %w", directory, err)
	}
	defer parent.Close()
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
		if err != nil {
			if cleanupErr := ops.discardStage(stage); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("discard Windows replacement file: %w", cleanupErr))
			}
		}
		stage.Close()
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
	return ops.withTarget(parent, func() error {
		// Share modes protect the name, but do not exclude a WRITE_DAC-only handle.
		current, err := readParent()
		if err != nil {
			return err
		}
		if approved.sddl != current.sddl {
			return fmt.Errorf("refuse Windows replacement in directory %q: security descriptor changed", directory)
		}
		return ops.publish(stage, parent)
	})
}

func replaceVerifiedWindowsFile(
	original os.FileInfo,
	open func() (*os.File, error),
	lookupSID func() (string, error),
	readDACL func(*os.File) (windowsDACL, error),
	replace func(*os.File) error,
) error {
	file, err := open()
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
	err = checkWindowsReplacement(lookupSID, func() (windowsDACL, error) {
		return readDACL(file)
	})
	if err != nil {
		return err
	}
	return replace(file)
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
