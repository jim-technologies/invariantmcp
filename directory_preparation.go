package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// prepareDirectoryComponents finds the nearest existing directory, then
// creates and verifies each missing component on the way back down.
func prepareDirectoryComponents[Directory io.Closer](path string, open func(string) (Directory, error), mkdir func(string) error) error {
	dir, err := open(path)
	// Only a missing-path error from the open can trigger creation. The
	// checked opener wraps verification errors separately.
	if os.IsNotExist(err) {
		parent := filepath.Dir(path)
		if parent == path {
			return err
		}
		if err := prepareDirectoryComponents(parent, open, mkdir); err != nil {
			return err
		}
		// A concurrent creator may have won. Verify the resulting directory
		// with the same no-reparse opener before proceeding.
		if err := mkdir(path); err != nil && !os.IsExist(err) {
			return err
		}
		dir, err = open(path)
	}
	if err != nil {
		return fmt.Errorf("open directory %q: %w", path, err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close prepared directory %q: %w", path, err)
	}
	return nil
}
