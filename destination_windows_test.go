package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/jim-technologies/invariantmcp/mcpconfig/v1"
	"golang.org/x/sys/windows"
)

func TestWindowsPrivateDescriptorRoundTrip(t *testing.T) {
	file, err := createWindowsPrivateFile(
		func() (string, error) { return testWindowsSID, nil },
		windows.SecurityDescriptorFromString,
		func() (bool, error) { return true, nil },
		func(sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
			roundTrip, err := windows.SecurityDescriptorFromString(sd.String())
			if err != nil {
				t.Fatalf("round-trip SDDL %q: %v", sd.String(), err)
			}
			assertWindowsPrivateDescriptor(t, roundTrip, testWindowsSID)
			return os.Stdin, nil
		},
	)
	if err != nil || file != os.Stdin {
		t.Fatalf("file = %v, err = %v", file, err)
	}
}

func TestWindowsReplacementDescriptors(t *testing.T) {
	for _, tt := range []struct {
		name  string
		sddl  string
		allow bool
	}{
		{name: "absent DACL", sddl: "O:" + testWindowsSID, allow: true},
		{name: "empty DACL", sddl: "D:P"},
		{name: "inherited owner allow", sddl: "D:(A;ID;FA;;;" + testWindowsSID + ")", allow: true},
		{name: "owner limited", sddl: "D:P(A;;FR;;;" + testWindowsSID + ")"},
		{name: "owner deny first", sddl: "D:P(D;;FW;;;" + testWindowsSID + ")(A;;FA;;;" + testWindowsSID + ")"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tt.sddl)
			if err != nil {
				t.Fatal(err)
			}
			err = checkWindowsReplacement(func() (string, error) { return testWindowsSID, nil }, func() (windowsDACL, error) {
				return windowsDACLFromDescriptor(sd)
			})
			if (err == nil) != tt.allow {
				t.Fatalf("checkWindowsReplacement = %v, want allow = %v", err, tt.allow)
			}
		})
	}
	if _, err := windowsDACLFromDescriptor(nil); err == nil {
		t.Fatal("accepted a missing security descriptor")
	}
}

func TestWindowsOpenRefusesCreationWithoutSecurity(t *testing.T) {
	for _, security := range []*windows.SecurityAttributes{nil, {}} {
		_, err := openRelativeFile(windows.InvalidHandle, "fixture", windows.GENERIC_WRITE, windows.FILE_CREATE, security)
		if err == nil || !strings.Contains(err.Error(), "without a security descriptor") {
			t.Fatalf("openRelativeFile = %v, want security descriptor refusal", err)
		}
	}
}

func TestConvertWindowsByDefault(t *testing.T) {
	dir, sid := privateWindowsTestDirectory(t)
	target := filepath.Join(dir, "mcp.json")
	secondInput := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(secondInput, []byte(`{"mcpServers":{"c987-native-fixture":{"command":"fixture"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var original os.FileInfo
	for _, step := range []string{"create", "replace"} {
		t.Run(step, func(t *testing.T) {
			request := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", "mcp.json"), Out: target}
			if step == "replace" {
				request.In = secondInput
			}
			result, err := (&ConfigService{}).Convert(t.Context(), request)
			if err != nil || result.GetServerCount() == 0 {
				t.Fatalf("Convert() = %v, %v", result, err)
			}
			for _, path := range []string{target, filepath.Join(dir, ".invariantmcp.lock")} {
				sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
				if err != nil {
					t.Fatal(err)
				}
				assertWindowsPrivateDescriptor(t, sd, sid)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if step == "create" {
				original = info
			} else {
				if os.SameFile(original, info) {
					t.Fatal("merge did not publish a new file")
				}
				data, err := os.ReadFile(target)
				if err != nil || !strings.Contains(string(data), "c987-native-fixture") {
					t.Fatalf("replacement did not contain the merged input: %v", err)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatalf("unexpected entries after %s: %v, %v", step, entries, err)
			}
		})
	}
}

func TestWindowsPublishRefusesACLChangedDuringMerge(t *testing.T) {
	dir, sid := privateWindowsTestDirectory(t)
	target := filepath.Join(dir, "mcp.json")
	req := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", "mcp.json"), Out: target}
	if _, err := (&ConfigService{}).Convert(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	existing, err := openDestination(root, "mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	original, err := existing.Stat()
	joinCloseError(&err, "close original destination", existing.Close())
	if err != nil {
		t.Fatal(err)
	}
	// Drop FILE_EXECUTE while preserving the rights needed to read and clean up
	// the fixture. This changes the DACL without changing the merge's metadata.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x1f01df;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(target, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	err = writePrivateOutput(root, "mcp.json", []byte("replacement"), original)
	if err == nil || !strings.Contains(err.Error(), "refuse to replace destination") {
		t.Fatalf("writePrivateOutput = %v, want ACL refusal", err)
	}
	after, err := os.ReadFile(target)
	if err != nil || string(after) != string(content) {
		t.Fatalf("destination contents changed, read error = %v", err)
	}
	current, err := os.Stat(target)
	if err != nil || !os.SameFile(original, current) {
		t.Fatalf("refusal changed destination identity: %v", err)
	}
	security, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || before.String() != security.String() {
		t.Fatalf("refusal changed the tightened destination DACL: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 || entries[0].Name() != ".invariantmcp.lock" || entries[1].Name() != "mcp.json" {
		t.Fatalf("unexpected entries after refusal: %v, %v", entries, err)
	}
}

func TestWindowsReplacementDirectory(t *testing.T) {
	t.Run("protected parent rejects DELETE opens", func(t *testing.T) {
		dir, _ := privateWindowsTestDirectory(t)
		assertWindowsDeleteOpen(t, dir)
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		parent, err := openWindowsReplacementParent(root)
		if closeErr := root.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		other, err := openWindowsTestDirectory(dir, windows.DELETE)
		if err == nil {
			if closeErr := windows.CloseHandle(other); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Errorf("parent DELETE open = %v, want sharing violation", err)
		}
		if err := parent.Close(); err != nil {
			t.Fatal(err)
		}
		assertWindowsDeleteOpen(t, dir)
	})
	for _, name := range []string{"initially writable parent", "parent DACL changes before rename", "rename fails"} {
		t.Run(name, func(t *testing.T) {
			dir, user := privateWindowsTestDirectory(t)
			path := filepath.Join(dir, "mcp.json")
			req := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", "mcp.json"), Out: path}
			if _, err := (&ConfigService{}).Convert(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			original, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			ops := windowsReplacementOperations(root, "mcp.json", user, original)

			want := dir
			switch name {
			case "initially writable parent":
				setWindowsTestDirectoryDACL(t, dir, "D:P(A;;FA;;;"+user+")(A;;0x2;;;WD)")
			case "parent DACL changes before rename":
				editor, err := openWindowsTestDirectory(dir, windows.WRITE_DAC)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(editor)
				withTarget := ops.withTarget
				ops.withTarget = func(parent *os.File, publish windowsTargetAction) error {
					return withTarget(parent, func(target *os.File, closeTarget func() error) error {
						dacl := windowsTestDACL(t, "D:P(A;;FA;;;"+user+")(A;;0x2;;;WD)")
						if err := windows.SetSecurityInfo(editor, windows.SE_FILE_OBJECT,
							windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
							t.Fatalf("change parent DACL through existing WRITE_DAC handle: %v", err)
						}
						return publish(target, closeTarget)
					})
				}
			case "rename fails":
				want = "rename Windows replacement file"
				ops.publish = func(stage, parent, _ *os.File, _ func() error) (bool, error) {
					// Force the actual rename API to refuse an occupied directory name.
					err := renameWindowsStage(stage, parent, "occupied", windows.FileRenameInfoEx,
						windows.FILE_RENAME_REPLACE_IF_EXISTS|windows.FILE_RENAME_POSIX_SEMANTICS)
					return err == nil, err
				}
				if err := os.Mkdir(filepath.Join(dir, "occupied"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			err = replaceInWindowsDirectory(dir, "mcp.json", user, []byte("replacement"), ops)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("replacement = %v, want %q", err, want)
			}
			current, err := os.Stat(path)
			if err != nil || !os.SameFile(original, current) {
				t.Fatalf("refusal changed destination identity: %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != string(content) {
				t.Fatalf("refusal changed destination contents: %v", err)
			}
			after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil || before.String() != after.String() {
				t.Fatalf("refusal changed destination security descriptor: %v", err)
			}
			entries, err := os.ReadDir(dir)
			if name == "rename fails" {
				if rmErr := os.Remove(filepath.Join(dir, "occupied")); rmErr != nil {
					t.Fatal(rmErr)
				}
				entries, err = os.ReadDir(dir)
			}
			if err != nil || len(entries) != 2 || entries[0].Name() != ".invariantmcp.lock" || entries[1].Name() != "mcp.json" {
				t.Fatalf("unexpected directory entries after refusal: %v, %v", entries, err)
			}
		})
	}
}

func assertWindowsDeleteOpen(t *testing.T, dir string) {
	t.Helper()
	handle, err := openWindowsTestDirectory(dir, windows.DELETE)
	if err != nil {
		t.Fatalf("control DELETE open without the replacement handle: %v", err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsFirstWriteRequiresPrivateDirectory(t *testing.T) {
	for _, fixture := range []string{"outsider read grant", "junction"} {
		t.Run(fixture, func(t *testing.T) {
			dir, user := privateWindowsTestDirectory(t)
			parent := dir
			want := "grants access"
			if fixture == "junction" {
				want = "without a reparse point"
				parent = filepath.Join(t.TempDir(), "junction")
				if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", parent, dir).CombinedOutput(); err != nil {
					t.Fatalf("create junction: %v (%s)", err, out)
				}
			} else {
				setWindowsTestDirectoryDACL(t, dir, "D:P(A;;FA;;;"+user+")(A;;FR;;;WD)")
			}
			req := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", "mcp.json"), Out: filepath.Join(parent, "mcp.json")}
			result, err := (&ConfigService{}).Convert(t.Context(), req)
			if result != nil || err == nil || !strings.Contains(err.Error(), parent) || !strings.Contains(err.Error(), want) {
				t.Fatalf("Convert = %v, %v, want directory refusal", result, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("unexpected entries after first-write refusal: %v, %v", entries, err)
			}
		})
	}
}

func TestWindowsNativeReplacement(t *testing.T) {
	for _, useFallback := range []bool{false, true} {
		name := "FileRenameInfoEx"
		if useFallback {
			name = "MoveFileEx"
		}
		t.Run(name, func(t *testing.T) { testWindowsNativeReplacement(t, useFallback) })
	}
}

func testWindowsNativeReplacement(t *testing.T, useFallback bool) {
	t.Helper()
	dir, user := privateWindowsTestDirectory(t)
	const name = "mcp.json"
	path := filepath.Join(dir, name)
	req := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", name), Out: path}
	if _, err := (&ConfigService{}).Convert(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ops := windowsReplacementOperations(root, name, user, original)
	ops.publish = func(stage, parent, target *os.File, closeTarget func() error) (bool, error) {
		if !useFallback {
			err := renameWindowsStage(stage, parent, name, windows.FileRenameInfoEx,
				windows.FILE_RENAME_REPLACE_IF_EXISTS|windows.FILE_RENAME_POSIX_SEMANTICS)
			return err == nil, err
		}
		return renameWindowsReplacement(func() error { return windows.ERROR_INVALID_PARAMETER }, func() (bool, error) {
			return moveWindowsStage(stage, parent, target, closeTarget, name, user)
		})
	}
	const content = "native replacement"
	if err := replaceInWindowsDirectory(dir, name, user, []byte(content), ops); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(path)
	if err != nil || os.SameFile(original, current) {
		t.Fatalf("replacement did not publish a different file: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != content {
		t.Fatalf("replacement contents = %q, read error = %v", after, err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	assertWindowsPrivateDescriptor(t, sd, user)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 || entries[0].Name() != ".invariantmcp.lock" || entries[1].Name() != name {
		t.Fatalf("unexpected entries after replacement: %v, %v", entries, err)
	}
}

func privateWindowsTestDirectory(t *testing.T) (dir, user string) {
	t.Helper()
	dir = t.TempDir()
	user, err := currentWindowsUserSID()
	if err != nil {
		t.Fatal(err)
	}
	setWindowsTestDirectoryDACL(t, dir, "D:P(A;;FA;;;"+user+")(A;;FA;;;SY)(A;;FA;;;BA)")
	return dir, user
}

func windowsTestDACL(t *testing.T, sddl string) *windows.ACL {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	return dacl
}

func setWindowsTestDirectoryDACL(t *testing.T, path, sddl string) {
	t.Helper()
	dacl := windowsTestDACL(t, sddl)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func openWindowsTestDirectory(path string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func assertWindowsPrivateDescriptor(t *testing.T, sd *windows.SECURITY_DESCRIPTOR, sid string) {
	t.Helper()
	control, _, err := sd.Control()
	const expectedControl = windows.SE_DACL_PRESENT | windows.SE_DACL_PROTECTED
	if err != nil || control&expectedControl != expectedControl {
		t.Fatalf("control = %#x, err = %v, want a present, protected DACL", control, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != sid {
		t.Fatalf("owner = %v, err = %v, want %s", owner, err, sid)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("DACL = %v, err = %v, want exactly one ACE", dacl, err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if ace.Header.AceFlags != 0 || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != 0x001f01ff {
		t.Fatalf("unexpected ACE header or rights: %+v", ace)
	}
	entries, err := windowsDACLFromDescriptor(sd)
	if err != nil || len(entries.entries) != 1 || entries.entries[0].sid != sid {
		t.Fatalf("DACL = %+v, err = %v, want access restricted to %s", entries, err, sid)
	}
}
