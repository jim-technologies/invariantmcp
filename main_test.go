package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestHTTPProjectionRejected(t *testing.T) {
	if os.Getenv("INVARIANTMCP_TEST_HTTP_FLAG") == "1" {
		os.Args = []string{"invariantmcp", "--http"}
		main()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHTTPProjectionRejected$")
	cmd.Env = append(os.Environ(), "INVARIANTMCP_TEST_HTTP_FLAG=1")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 ||
		!strings.Contains(string(out), "HTTP projection has been retired") {
		t.Fatalf("expected HTTP rejection, got %v: %s", err, out)
	}
}
