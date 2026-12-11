package main

import (
	"fmt"
	"os"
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
	inheritOnly bool
	inherited   bool
	sid         string
	mask        uint32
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
