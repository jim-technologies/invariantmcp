package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pb "github.com/jim-technologies/invariantmcp/mcpconfig/v1"
)

func TestConvert(t *testing.T) {
	requirePOSIXConversion(t)
	tests := []struct {
		name string
		in   string // relative to testdata
		out  string // basename for temp output
		want string // relative to testdata, expected output to compare against
	}{
		{
			name: "cursor to codex",
			in:   "cursor/mcp.json",
			out:  ".codex/config.toml",
			want: "codex/.codex/config.toml",
		},
		{
			name: "cursor to claude",
			in:   "cursor/mcp.json",
			out:  "claude_desktop_config.json",
			want: "claude/claude_desktop_config.json",
		},
		{
			name: "opencode to cursor",
			in:   "opencode/opencode.json",
			out:  "mcp.json",
			want: "",
		},
		{
			name: "cline to cursor",
			in:   "cline/cline_mcp_settings.json",
			out:  "mcp.json",
			want: "",
		},
		{
			name: "cursor to cline",
			in:   "cursor/mcp.json",
			out:  "cline_mcp_settings.json",
			want: "",
		},
		{
			name: "claude code to codex",
			in:   "claudecode/.mcp.json",
			out:  ".codex/config.toml",
			want: "claudecode/.codex/config.toml",
		},
	}

	svc := &ConfigService{}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inPath := filepath.Join("testdata", tt.in)
			outDir := t.TempDir()
			outPath := filepath.Join(outDir, tt.out)

			resp, err := svc.Convert(context.Background(), &pb.ConvertRequest{
				In:  inPath,
				Out: outPath,
			})
			if err != nil {
				t.Fatalf("Convert() error: %v", err)
			}

			if resp.ServerCount == 0 {
				t.Fatal("expected at least 1 server")
			}

			assertPrivateOutput(t, outPath)
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read output: %v", err)
			}

			if tt.want != "" {
				wantBytes, err := os.ReadFile(filepath.Join("testdata", tt.want))
				if err != nil {
					t.Fatalf("read expected: %v", err)
				}
				if strings.TrimSpace(string(got)) != strings.TrimSpace(string(wantBytes)) {
					t.Errorf("output mismatch\ngot:\n%s\nwant:\n%s", got, wantBytes)
				}
			}
		})
	}
}

func TestConvertUnknownPath(t *testing.T) {
	svc := &ConfigService{}
	_, err := svc.Convert(context.Background(), &pb.ConvertRequest{
		In:  "some/random/file.txt",
		Out: "another/random/file.txt",
	})
	if err == nil {
		t.Fatal("expected error for unknown path")
	}
}

func TestConvertRejectsDestinationSymlink(t *testing.T) {
	requirePOSIXConversion(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "managed.json")
	original := []byte("{\"mcpServers\":{}}\n")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "mcp.json")
	if err := os.Symlink(target, out); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := (&ConfigService{}).Convert(context.Background(), &pb.ConvertRequest{
		In:  filepath.Join("testdata", "cursor", "mcp.json"),
		Out: out,
	})
	if err == nil || !strings.Contains(err.Error(), "destination must be a regular file") {
		t.Fatalf("Convert() error = %v, want destination symlink rejection", err)
	}
	if link, err := os.Readlink(out); err != nil || link != target {
		t.Fatalf("destination symlink changed: %s, %v", link, err)
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != string(original) {
		t.Fatalf("managed target changed: %v", err)
	}
}

func TestConvertMergesExistingTarget(t *testing.T) {
	requirePOSIXConversion(t)
	svc := &ConfigService{}
	inPath := filepath.Join("testdata", "cursor", "mcp.json")
	outDir := t.TempDir()
	outPath := filepath.Join(outDir, ".codex", "config.toml")

	existingBytes, err := os.ReadFile(filepath.Join("testdata", "merge", ".codex", "config.toml"))
	if err != nil {
		t.Fatalf("read existing target fixture: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatalf("create output dir: %v", err)
	}
	if err := os.WriteFile(outPath, existingBytes, 0o644); err != nil {
		t.Fatalf("write existing target fixture: %v", err)
	}

	if err := os.Chmod(outPath, 0o644); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.Convert(context.Background(), &pb.ConvertRequest{
		In:  inPath,
		Out: outPath,
	})
	if err != nil {
		t.Fatalf("Convert() error: %v", err)
	}
	if resp.ServerCount != 3 {
		t.Fatalf("Convert() server count = %d, want 3", resp.ServerCount)
	}

	assertPrivateOutput(t, outPath)
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read merged output: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "merge", ".codex", "merged_config.toml"))
	if err != nil {
		t.Fatalf("read expected merged output: %v", err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(string(want)) {
		t.Fatalf("merged output mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestConvertPreservesUnrelatedTargetFields(t *testing.T) {
	requirePOSIXConversion(t)
	svc := &ConfigService{}
	inPath := filepath.Join("testdata", "cursor", "mcp.json")
	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "opencode.json")

	existingBytes, err := os.ReadFile(filepath.Join("testdata", "merge", "opencode.json"))
	if err != nil {
		t.Fatalf("read existing opencode fixture: %v", err)
	}
	if err := os.WriteFile(outPath, existingBytes, 0o644); err != nil {
		t.Fatalf("write existing opencode fixture: %v", err)
	}

	_, err = svc.Convert(context.Background(), &pb.ConvertRequest{
		In:  inPath,
		Out: outPath,
	})
	if err != nil {
		t.Fatalf("Convert() error: %v", err)
	}

	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read merged opencode output: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "merge", "merged_opencode.json"))
	if err != nil {
		t.Fatalf("read expected merged opencode output: %v", err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(string(want)) {
		t.Fatalf("merged opencode output mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestAdapterForPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"~/.cursor/mcp.json", "cursor"},
		{".cursor/mcp.json", "cursor"},
		{"/home/user/project/mcp.json", "cursor"},
		{"~/Library/Application Support/Claude/claude_desktop_config.json", "claude"},
		{"/home/user/.config/claude/claude_desktop_config.json", "claude"},
		{"./.mcp.json", "claudecode"},
		{"/home/user/project/.mcp.json", "claudecode"},
		{"/home/user/.codex/config.toml", "codex"},
		{"/home/user/.config/opencode/opencode.json", "opencode"},
		{"/home/user/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "cline"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			a, err := adapterForPath(tt.path)
			if err != nil {
				t.Fatalf("adapterForPath(%q) error: %v", tt.path, err)
			}
			if a.ID() != tt.want {
				t.Errorf("adapterForPath(%q) = %q, want %q", tt.path, a.ID(), tt.want)
			}
		})
	}
}

func assertPrivateOutput(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("output permissions = %#o, want 0600", mode)
	}
}

func TestConcurrentConversionsPreserveEveryMerge(t *testing.T) {
	requirePOSIXConversion(t)
	const conversions = 12
	out := filepath.Join(t.TempDir(), "mcp.json")
	var inputs []string
	for i := range conversions {
		in := filepath.Join(t.TempDir(), "mcp.json")
		data := fmt.Appendf(nil, `{"mcpServers":{"fixture-%d":{"command":"echo"}}}`, i)
		if err := os.WriteFile(in, data, 0o600); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, in)
	}
	start := make(chan struct{})
	results := make(chan error, conversions)
	for _, in := range inputs {
		go func() {
			<-start
			_, err := (&ConfigService{}).Convert(t.Context(), &pb.ConvertRequest{In: in, Out: out})
			results <- err
		}()
	}
	close(start)
	for range conversions {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	output, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := (&cursorAdapter{}).Import(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != conversions {
		t.Fatalf("got %d merged servers, want %d", len(cfg.Servers), conversions)
	}
	assertPrivateOutput(t, out)
}

func TestPublishRejectsDestinationReplacedDuringMerge(t *testing.T) {
	requirePOSIXConversion(t)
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

func requirePOSIXConversion(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("config conversion requires POSIX file permissions")
	}
}

func TestConvertRefusesWindowsWithoutWriting(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows conversion admission")
	}
	t.Setenv(windowsConversionOptIn, "")
	root := t.TempDir()
	target := filepath.Join(root, "new", "mcp.json")
	_, err := (&ConfigService{}).Convert(t.Context(), &pb.ConvertRequest{
		In:  filepath.Join("testdata", "cursor", "mcp.json"),
		Out: target,
	})
	if err == nil || !strings.Contains(err.Error(), windowsConversionOptIn+"=1") {
		t.Errorf("Convert() error = %v, want Windows refusal", err)
	}
	if _, err := os.Stat(filepath.Dir(target)); !os.IsNotExist(err) {
		t.Errorf("destination directory should be absent, stat returned %v", err)
	}
}

func TestConvertWindowsOptInWritesOutput(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows conversion admission")
	}
	t.Setenv(windowsConversionOptIn, "1")
	target := filepath.Join(t.TempDir(), "mcp.json")
	_, err := (&ConfigService{}).Convert(t.Context(), &pb.ConvertRequest{
		In:  filepath.Join("testdata", "cursor", "mcp.json"),
		Out: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(target); err != nil || info.Size() == 0 {
		t.Fatalf("expected populated destination, stat returned %v, %v", info, err)
	}
}

func TestAuthorizeWindowsConversion(t *testing.T) {
	for _, optIn := range []string{"", "0", "true", "1"} {
		t.Run("opt-in="+optIn, func(t *testing.T) {
			var warnings bytes.Buffer
			getenv := func(key string) string {
				if key != windowsConversionOptIn {
					t.Fatalf("read unexpected environment variable %q", key)
				}
				return optIn
			}
			err := authorizeConversion("windows", getenv, &warnings)
			if optIn == "1" {
				if err != nil || !strings.Contains(warnings.String(), "Warning: Windows conversion") ||
					!strings.Contains(warnings.String(), "ACL") {
					t.Fatalf("authorization returned %v and warning %q", err, &warnings)
				}
			} else if err == nil || !strings.Contains(err.Error(), windowsConversionOptIn+"=1") || warnings.Len() != 0 {
				t.Fatalf("expected refusal, got %v and warning %q", err, &warnings)
			}
		})
	}
	if err := authorizeConversion("windows", func(string) string { return "1" }, failingWarningWriter{}); err == nil {
		t.Fatal("allowed conversion without printing the warning")
	}
	if err := authorizeConversion("linux", func(string) string {
		t.Fatal("looked up the Windows opt-in on Linux")
		return ""
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

type failingWarningWriter struct{}

func (failingWarningWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}
