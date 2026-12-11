//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/jim-technologies/invariantmcp/mcpconfig/v1"
	"golang.org/x/sys/unix"
)

func TestConvertRejectsFIFOWithoutWaitingForWriter(t *testing.T) {
	out := filepath.Join(t.TempDir(), "mcp.json")
	if err := unix.Mkfifo(out, 0o600); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		_, err := (&ConfigService{}).Convert(t.Context(), &pb.ConvertRequest{
			In: "testdata/cursor/mcp.json", Out: out,
		})
		finished <- err
	}()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("converter accepted a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("converter blocked on the FIFO")
	}
}

func TestPublishRejectsDestinationReplacedDuringMerge(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const dest = "mcp.json"
	if err := dir.WriteFile(dest, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := dir.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Rename(dest, "previous"); err != nil {
		t.Fatal(err)
	}
	if err := dir.WriteFile(dest, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []os.FileInfo{original, nil} {
		if err := writePrivateOutput(dir, dest, []byte("merged"), snapshot); err == nil {
			t.Fatal("published over the replacement")
		}
	}
	data, err := dir.ReadFile(dest)
	if err != nil || string(data) != "replacement" {
		t.Fatal("replacement was modified")
	}
}
