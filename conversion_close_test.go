package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/jim-technologies/invariantmcp/mcpconfig/v1"
)

type closeFaultFile struct {
	*os.File
	closeWithFault func() error
}

func (f closeFaultFile) Close() error {
	if err := f.File.Close(); err != nil {
		return err
	}
	return f.closeWithFault()
}

func TestConvertSourceCloseFailure(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "destination")
	request := &pb.ConvertRequest{
		In:  filepath.Join("testdata", "cursor", "mcp.json"),
		Out: filepath.Join(directory, "mcp.json"),
	}
	failure := errors.New("injected source close failure")
	closes := 0
	result, err := convert(request, conversionFileOps{
		openSource: func(path string) (io.ReadCloser, error) {
			file, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			return closeFaultFile{file, func() error {
				closes++
				return failure
			}}, nil
		},
		prepareDirectory: func(string) error {
			t.Fatal("prepared the destination after the source close failed")
			return nil
		},
		openDirectory: func(string) (*destinationDirectory, error) {
			t.Fatal("opened the destination for locking after the source close failed")
			return nil, nil
		},
	})
	if result != nil || !errors.Is(err, failure) || !strings.Contains(err.Error(), "close source") || closes != 1 {
		t.Fatalf("conversion = %v, %v after %d source closes", result, err, closes)
	}
	if _, err := os.Lstat(directory); !os.IsNotExist(err) {
		t.Fatalf("destination directory should be absent, got %v", err)
	}
}

func TestConvertPreparationCloseFailure(t *testing.T) {
	base := t.TempDir()
	component := filepath.Join(base, "first")
	directory := filepath.Join(component, "second")
	request := &pb.ConvertRequest{
		In:  filepath.Join("testdata", "cursor", "mcp.json"),
		Out: filepath.Join(directory, "mcp.json"),
	}
	failure := errors.New("injected directory preparation close failure")
	closes := 0
	result, err := convert(request, conversionFileOps{
		openSource: openSourceFile,
		prepareDirectory: func(path string) error {
			return prepareDirectoryComponents(path, func(path string) (io.Closer, error) {
				file, err := os.Open(path)
				if err != nil {
					return nil, err
				}
				return closeFaultFile{file, func() error {
					closes++
					if path == component {
						return failure
					}
					return nil
				}}, nil
			}, func(path string) error { return os.Mkdir(path, 0o700) })
		},
		openDirectory: func(string) (*destinationDirectory, error) {
			t.Fatal("opened the destination for locking after the preparation close failed")
			return nil, nil
		},
	})
	if result != nil || !errors.Is(err, failure) || !strings.Contains(err.Error(), "close prepared directory") || closes != 2 {
		t.Fatalf("conversion = %v, %v after %d directory closes", result, err, closes)
	}
	if info, err := os.Stat(component); err != nil || !info.IsDir() {
		t.Fatalf("first component was not created: %v, %v", info, err)
	}
	if _, err := os.Lstat(directory); !os.IsNotExist(err) {
		t.Fatalf("destination directory should be absent, got %v", err)
	}
}
