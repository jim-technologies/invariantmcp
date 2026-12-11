package main

import (
	"errors"
	"os"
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
		_, err = openTransactedFile(windows.InvalidHandle, "fixture", windows.GENERIC_WRITE, 0, windows.CREATE_NEW, 0, security)
		if err == nil || !strings.Contains(err.Error(), "without a security descriptor") {
			t.Fatalf("openTransactedFile = %v, want security descriptor refusal", err)
		}
	}
}

func TestConvertWindowsByDefault(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mcp.json")
	request := &pb.ConvertRequest{In: filepath.Join("testdata", "cursor", "mcp.json"), Out: target}
	sid, err := currentWindowsUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"create", "replace"} {
		t.Run(step, func(t *testing.T) {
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
		})
	}
}

func TestWindowsPublishRefusesACLChangedDuringMerge(t *testing.T) {
	dir := t.TempDir()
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
	existing.Close()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := currentWindowsUserSID()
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
	err = writePrivateOutput(root, "mcp.json", []byte("replacement"), original)
	if err == nil || !strings.Contains(err.Error(), "refuse to replace destination") {
		t.Fatalf("writePrivateOutput = %v, want ACL refusal", err)
	}
	after, err := os.ReadFile(target)
	if err != nil || string(after) != string(content) {
		t.Fatalf("destination contents changed, read error = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected entries after refusal: %v, %v", entries, err)
	}
}

func TestWindowsReplacementTransaction(t *testing.T) {
	for _, withACLWriter := range []bool{false, true} {
		name := "rollback retains the verified destination"
		if withACLWriter {
			name = "blocks a competing DACL write"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcp.json")
			const content = "original destination"
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			initial, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			original, err := initial.Stat()
			initial.Close()
			if err != nil {
				t.Fatal(err)
			}
			var editor windows.Handle
			if withACLWriter {
				path16, err := windows.UTF16PtrFromString(path)
				if err != nil {
					t.Fatal(err)
				}
				editor, err = windows.CreateFile(path16, windows.WRITE_DAC,
					windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
					nil, windows.OPEN_EXISTING, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(editor)
			}
			tx, err := beginWindowsFileTransaction()
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if tx != windows.InvalidHandle {
					windows.CloseHandle(tx)
				}
			}()
			verified, err := openWindowsReplacementTarget(tx, path)
			switch {
			case withACLWriter && (errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
				errors.Is(err, windows.ERROR_TRANSACTIONAL_CONFLICT)):
				t.Logf("competing handle blocked replacement open: %v", err)
			case err != nil:
				t.Fatal(err)
			default:
				defer verified.Close()
				if withACLWriter {
					_, err := readWindowsFileDACL(verified)
					if err != nil {
						t.Fatal(err)
					}
					sid, err := currentWindowsUserSID()
					if err != nil {
						t.Fatal(err)
					}
					sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x1f01df;;;" + sid + ")")
					if err != nil {
						t.Fatal(err)
					}
					dacl, _, err := sd.DACL()
					if err != nil {
						t.Fatal(err)
					}
					err = windows.SetSecurityInfo(editor, windows.SE_FILE_OBJECT,
						windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
					if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_TRANSACTIONAL_CONFLICT) {
						t.Fatalf("SetSecurityInfo during replacement = %v, want sharing or transaction conflict", err)
					}
				}
				if err := verified.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := windows.CloseHandle(tx); err != nil {
				t.Fatal(err)
			}
			tx = windows.InvalidHandle
			current, err := os.Stat(path)
			if err != nil || !os.SameFile(original, current) {
				t.Fatalf("rollback did not preserve destination identity: %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != content {
				t.Fatalf("rollback changed destination contents: %v", err)
			}
		})
	}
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
