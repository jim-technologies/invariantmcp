//go:build unix

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type destinationDirectory = os.Root

func prepareDestinationDirectory(path string) error {
	return os.MkdirAll(path, 0o700)
}

func openDestinationDirectory(path string) (*destinationDirectory, error) {
	return os.OpenRoot(path)
}

// Lock the opened directory inode so converters using different path spellings
// still serialize the entire read, merge and publish. Close releases the lock.
func lockDestination(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(dir.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func openDestination(root *os.Root, name string) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("destination must be a regular file, not a symlink: %w", err)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	// Keep ownership of the nonblocking descriptor. os.NewFile can register a
	// nonblocking FIFO with the poller, so the caller must stat before reading.
	return os.NewFile(uintptr(fd), name), nil
}

func createDestination(root *os.Root, name string, content []byte) error {
	return withPrivateOutput(root, content, func(temp string) error {
		// Publish a newly created destination only while its name is still free.
		return root.Link(temp, name)
	})
}

func withPrivateOutput(dir *os.Root, content []byte, publish func(string) error) error {
	temp := ".invariantmcp-" + rand.Text()
	file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer dir.Remove(temp)
	_, writeErr := file.Write(content)
	if err := file.Close(); err != nil && writeErr == nil {
		return err
	}
	if writeErr != nil {
		return writeErr
	}
	return publish(temp)
}

func replaceDestination(root *os.Root, name string, content []byte, original os.FileInfo) error {
	return withPrivateOutput(root, content, func(temp string) error {
		current, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("recheck destination: %w", err)
		}
		if err := checkDestinationUnchanged(original, current); err != nil {
			return err
		}
		return root.Rename(temp, name)
	})
}
