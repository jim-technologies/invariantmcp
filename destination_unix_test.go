//go:build unix

package main

import (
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
