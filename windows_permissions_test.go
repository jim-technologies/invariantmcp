package main

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

const testWindowsSID = "S-1-5-21-111-222-333-1001"

func TestCreateWindowsPrivateFile(t *testing.T) {
	failure := errors.New("injected failure")
	for _, tt := range []struct {
		name  string
		calls []string
		err   string
		cause error
	}{
		{name: "protected descriptor", calls: []string{"lookup", "parse", "volume", "create"}},
		{name: "SID lookup fails", calls: []string{"lookup"}, err: "look up current Windows user SID", cause: failure},
		{name: "empty SID", calls: []string{"lookup"}, err: "empty SID"},
		{name: "descriptor construction fails", calls: []string{"lookup", "parse"}, err: "construct Windows private file security descriptor", cause: failure},
		{name: "empty descriptor", calls: []string{"lookup", "parse"}, err: "empty descriptor"},
		{name: "filesystem query fails", calls: []string{"lookup", "parse", "volume"}, err: "check Windows filesystem ACL support", cause: failure},
		{name: "filesystem has no ACLs", calls: []string{"lookup", "parse", "volume"}, err: "does not support persistent ACLs"},
		{name: "creation fails", calls: []string{"lookup", "parse", "volume", "create"}, err: "create file with a protected Windows DACL", cause: failure},
		{name: "missing file handle", calls: []string{"lookup", "parse", "volume", "create"}, err: "no file handle"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			descriptor := new(string)
			lookup := func() (string, error) {
				calls = append(calls, "lookup")
				switch tt.name {
				case "SID lookup fails":
					return "", failure
				case "empty SID":
					return "", nil
				}
				return testWindowsSID, nil
			}
			parse := func(sddl string) (*string, error) {
				calls = append(calls, "parse")
				want := "O:S-1-5-21-111-222-333-1001D:P(A;;FA;;;S-1-5-21-111-222-333-1001)"
				if sddl != want {
					t.Fatalf("descriptor SDDL = %q, want %q", sddl, want)
				}
				switch tt.name {
				case "descriptor construction fails":
					return nil, failure
				case "empty descriptor":
					return nil, nil
				}
				return descriptor, nil
			}
			volume := func() (bool, error) {
				calls = append(calls, "volume")
				switch tt.name {
				case "filesystem query fails":
					return false, failure
				case "filesystem has no ACLs":
					return false, nil
				}
				return true, nil
			}
			create := func(got *string) (*os.File, error) {
				calls = append(calls, "create")
				if got != descriptor {
					t.Fatal("creation used a different security descriptor")
				}
				switch tt.name {
				case "creation fails":
					return nil, failure
				case "missing file handle":
					return nil, nil
				}
				return os.Stdin, nil
			}
			file, err := createWindowsPrivateFile(lookup, parse, volume, create)
			if !reflect.DeepEqual(calls, tt.calls) {
				t.Fatalf("calls = %v, want %v", calls, tt.calls)
			}
			if tt.err == "" {
				if err != nil || file != os.Stdin {
					t.Fatalf("file = %v, err = %v", file, err)
				}
				return
			}
			if file != nil || err == nil || !strings.Contains(err.Error(), tt.err) ||
				(tt.cause != nil && !errors.Is(err, tt.cause)) {
				t.Fatalf("file = %v, err = %v, want refusal containing %q", file, err, tt.err)
			}
		})
	}
}

func TestCheckWindowsReplacement(t *testing.T) {
	full := windowsACE{allow: true, sid: testWindowsSID, mask: 0x001f01ff}
	partial := windowsACE{allow: true, sid: testWindowsSID, mask: 0x001f01df}
	other := windowsACE{allow: true, sid: "S-1-1-0", mask: full.mask}
	inheritedOnly := full
	inheritedOnly.inheritOnly = true
	restriction := windowsACE{}
	inheritOnlyRestriction := windowsACE{inheritOnly: true}
	for _, tt := range []struct {
		name         string
		entries      []windowsACE
		unrestricted bool
		allow        bool
	}{
		{name: "null DACL", unrestricted: true, allow: true},
		{name: "empty DACL"},
		{name: "owner restricted", entries: []windowsACE{full}, allow: true},
		{name: "owner and others", entries: []windowsACE{other, full}, allow: true},
		{name: "owner rights split across entries", entries: []windowsACE{partial, {allow: true, sid: testWindowsSID, mask: 0x20}}, allow: true},
		{name: "owner limited", entries: []windowsACE{partial}},
		{name: "owner missing", entries: []windowsACE{other}},
		{name: "owner allow only inherited by children", entries: []windowsACE{inheritedOnly}},
		{name: "denial or unfamiliar ACE precedes full allow", entries: []windowsACE{restriction, full}},
		{name: "inherit-only denial", entries: []windowsACE{inheritOnlyRestriction, full}, allow: true},
		{name: "denial after full allow", entries: []windowsACE{full, restriction}, allow: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := checkWindowsReplacement(func() (string, error) { return testWindowsSID, nil }, func() (windowsDACL, error) {
				return windowsDACL{unrestricted: tt.unrestricted, entries: tt.entries}, nil
			})
			if (err == nil) != tt.allow {
				t.Fatalf("checkWindowsReplacement = %v, want allow = %v", err, tt.allow)
			}
			if err != nil && !strings.Contains(err.Error(), "refuse to replace destination") {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckWindowsReplacementFailsClosed(t *testing.T) {
	failure := errors.New("injected failure")
	err := checkWindowsReplacement(func() (string, error) { return "", failure }, func() (windowsDACL, error) {
		t.Fatal("queried DACL after SID lookup failed")
		return windowsDACL{}, nil
	})
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "look up current Windows user SID") {
		t.Fatalf("unexpected SID lookup error: %v", err)
	}
	err = checkWindowsReplacement(func() (string, error) { return testWindowsSID, nil }, func() (windowsDACL, error) {
		return windowsDACL{unrestricted: true}, failure
	})
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "read destination Windows DACL") {
		t.Fatalf("unexpected DACL read error: %v", err)
	}
}

func TestReplaceVerifiedWindowsFile(t *testing.T) {
	failure := errors.New("injected Windows replacement failure")
	for _, tt := range []struct {
		name  string
		want  string
		calls []string
	}{
		{name: "passes the verified handle to the callback", calls: []string{"open", "SID", "read", "replace"}},
		{name: "open fails", want: "recheck destination", calls: []string{"open"}},
		{name: "stat fails", want: "stat destination", calls: []string{"open"}},
		{name: "file changed", want: "destination changed", calls: []string{"open"}},
		{name: "SID lookup fails", want: "look up current Windows user SID", calls: []string{"open", "SID"}},
		{name: "DACL query fails", want: "read destination Windows DACL", calls: []string{"open", "SID", "read"}},
		{name: "DACL tightens after open", want: "refuse to replace destination", calls: []string{"open", "SID", "read"}},
		{name: "replace fails", want: "injected Windows replacement failure", calls: []string{"open", "SID", "read", "replace"}},
		{name: "close fails after replace", want: "close Windows destination", calls: []string{"open", "SID", "read", "replace"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file, err := os.CreateTemp(dir, "verified")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { file.Close() })
			original, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			// Model both an ACL change on the opened object and a different
			// object at the destination name after the check. The callback
			// must get the object whose DACL was read.
			byName := file
			dacl := windowsDACL{unrestricted: true}
			var verified *os.File
			var calls []string
			err = replaceVerifiedWindowsFile(original, func() (*os.File, error) {
				calls = append(calls, "open")
				switch tt.name {
				case "open fails":
					return nil, failure
				case "stat fails":
					if err := file.Close(); err != nil {
						t.Fatal(err)
					}
				case "file changed":
					if _, err := file.WriteString("changed contents"); err != nil {
						t.Fatal(err)
					}
				}
				return file, nil
			}, func() (string, error) {
				calls = append(calls, "SID")
				switch tt.name {
				case "SID lookup fails":
					return "", failure
				case "DACL tightens after open":
					dacl = windowsDACL{}
				}
				return testWindowsSID, nil
			}, func(opened *os.File) (windowsDACL, error) {
				calls = append(calls, "read")
				if tt.name == "DACL query fails" {
					return windowsDACL{}, failure
				}
				if opened != file {
					t.Fatal("read the DACL from a different handle")
				}
				verified = opened
				snapshot := dacl
				if tt.name == "passes the verified handle to the callback" {
					dacl = windowsDACL{}
					byName, err = os.CreateTemp(dir, "new-destination")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { byName.Close() })
				}
				return snapshot, nil
			}, func(opened *os.File, _ func() error) error {
				calls = append(calls, "replace")
				if opened != verified {
					t.Fatal("replacement used a different handle from the DACL check")
				}
				if _, err := opened.Stat(); err != nil {
					t.Fatalf("replacement received a closed handle: %v", err)
				}
				if tt.name == "passes the verified handle to the callback" &&
					(byName == opened || dacl.unrestricted) {
					t.Fatal("the fake did not change the destination during replacement")
				}
				if tt.name == "replace fails" {
					return failure
				}
				if tt.name == "close fails after replace" {
					return opened.Close()
				}
				return nil
			})
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("replacement returned %v, want %q", err, tt.want)
			}
			if !reflect.DeepEqual(calls, tt.calls) {
				t.Fatalf("calls = %v, want %v", calls, tt.calls)
			}
			if tt.name != "open fails" {
				if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("destination handle still open: %v", err)
				}
			}
		})
	}
}

func TestCheckWindowsReplacementParent(t *testing.T) {
	const outsider = "S-1-5-11"
	for _, tt := range []struct {
		name  string
		owner string
		ace   windowsACE
	}{
		{name: "user write", ace: windowsACE{allow: true, sid: testWindowsSID, mask: windowsFileAllAccess}},
		{name: "system write", ace: windowsACE{allow: true, sid: "S-1-5-18", mask: windowsFileAllAccess}},
		{name: "administrators write", ace: windowsACE{allow: true, sid: "S-1-5-32-544", mask: windowsFileAllAccess}},
		{name: "administrator owner", owner: "S-1-5-32-544", ace: windowsACE{allow: true, sid: testWindowsSID, mask: windowsFileAllAccess}},
		{name: "outsider deny", ace: windowsACE{deny: true, sid: outsider, mask: windowsFileAllAccess}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner := tt.owner
			if owner == "" {
				owner = testWindowsSID
			}
			security := windowsFileSecurity{owner: owner, protected: true, dacl: windowsDACL{entries: []windowsACE{tt.ace}}}
			if err := checkWindowsParent(security, testWindowsSID); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tt := range []struct {
		name string
		mask uint32
	}{
		{"read", 0x00120089},
		{"add file", 0x00000002}, {"add subdirectory", 0x00000004},
		{"delete child", 0x00000040}, {"write attributes", 0x00000100},
		{"delete", 0x00010000}, {"write DACL", 0x00040000}, {"write owner", 0x00080000},
		{"generic all", 0x10000000}, {"generic write", 0x40000000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			security := windowsFileSecurity{owner: testWindowsSID, protected: true,
				dacl: windowsDACL{entries: []windowsACE{{allow: true, sid: outsider, mask: tt.mask}}}}
			if err := checkWindowsParent(security, testWindowsSID); err == nil {
				t.Fatal("allowed an access grant for an outsider")
			}
		})
	}
	for _, name := range []string{"unprotected DACL", "null DACL", "untrusted owner", "unknown ACE"} {
		t.Run(name, func(t *testing.T) {
			security := windowsFileSecurity{owner: testWindowsSID, protected: true}
			switch name {
			case "unprotected DACL":
				security.protected = false
			case "null DACL":
				security.dacl.unrestricted = true
			case "untrusted owner":
				security.owner = outsider
			case "unknown ACE":
				security.dacl.entries = []windowsACE{{}}
			}
			if err := checkWindowsParent(security, testWindowsSID); err == nil {
				t.Fatal("allowed an unverifiable parent descriptor")
			}
		})
	}
}

func TestReplaceInWindowsDirectory(t *testing.T) {
	const directory = "private fixture directory"
	const content = "merged content"
	failure := errors.New("injected replacement failure")
	tests := []struct {
		name  string
		fail  string
		want  string
		calls string
	}{
		{"publishes flushed stage with the verified parent open", "", "", "open read create verify sync target read publish"},
		{"first write with a private parent", "", "", "open read create verify sync read publish"},
		{"invalid child name", "", "invalid Windows replacement file name", ""},
		{"open error", "open", directory, "open"},
		{"initial ACL read error", "read", directory, "open read"},
		{"untrusted parent", "", directory, "open read"},
		{"stage create error", "create", "injected", "open read create"},
		{"stage ACL error", "verify", "verify protected", "open read create verify discard"},
		{"stage write error", "", "write Windows replacement", "open read create verify discard"},
		{"flush error", "sync", "flush Windows replacement", "open read create verify sync discard"},
		{"target error", "target", "injected", "open read create verify sync target discard"},
		{"late ACL read error", "reread", directory, "open read create verify sync target read discard"},
		{"parent grants write after verification", "", directory, "open read create verify sync target read discard"},
		{"parent protection changes after verification", "", directory, "open read create verify sync target read discard"},
		{"parent changes to another valid ACL after verification", "", "security descriptor changed", "open read create verify sync target read discard"},
		{"rename error", "publish", "injected", "open read create verify sync target read publish discard"},
		{"cleanup error", "discard", "discard Windows replacement file", "open read create verify sync target read publish discard"},
		{"staging close fails after publication", "stage close", "close Windows replacement file", "open read create verify sync target read publish"},
		{"parent close fails after publication", "parent close", "close Windows replacement directory", "open read create verify sync target read publish"},
		{"target close fails after publication", "target close", "close Windows destination", "open read create verify sync target read publish"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			var parent, stage *os.File
			var calls []string
			if tt.name == "invalid child name" {
				err := replaceInWindowsDirectory(directory, "../mcp.json", testWindowsSID, nil, windowsDirectoryReplacement[*os.File]{})
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("replace = %v, want %q", err, tt.want)
				}
				return
			}
			assertOpen := func(got, want *os.File) {
				t.Helper()
				if got == nil || got != want {
					t.Fatal("operation used a different file handle")
				}
				if _, err := got.Stat(); err != nil {
					t.Fatalf("expected an open handle: %v", err)
				}
			}
			current := windowsFileSecurity{owner: testWindowsSID, protected: true, sddl: "initial descriptor"}
			writable := windowsDACL{entries: []windowsACE{{allow: true, sid: "S-1-1-0", mask: 0x2}}}
			if tt.name == "untrusted parent" {
				current.dacl = writable
			}
			ops := windowsDirectoryReplacement[*os.File]{
				openParent: func() (*os.File, error) {
					calls = append(calls, "open")
					if tt.fail == "open" {
						return nil, failure
					}
					var err error
					parent, err = os.Open(path)
					return parent, err
				},
				readParent: func(file *os.File) (windowsFileSecurity, error) {
					calls = append(calls, "read")
					assertOpen(file, parent)
					if tt.fail == "read" || (tt.fail == "reread" && len(calls) > 2) {
						return windowsFileSecurity{}, failure
					}
					return current, nil
				},
				createStage: func(file *os.File) (*os.File, error) {
					calls = append(calls, "create")
					assertOpen(file, parent)
					if tt.fail == "create" {
						return nil, failure
					}
					var err error
					if tt.name == "stage write error" {
						stage, err = os.Open(path)
					} else {
						stage, err = os.CreateTemp(path, "stage")
					}
					return stage, err
				},
				verifyStage: func(file *os.File) error {
					calls = append(calls, "verify")
					assertOpen(file, stage)
					if tt.fail == "verify" {
						return failure
					}
					return nil
				},
				syncStage: func(file *os.File) error {
					calls = append(calls, "sync")
					assertOpen(file, stage)
					got := make([]byte, len(content))
					if _, err := file.ReadAt(got, 0); err != nil || string(got) != content {
						t.Fatalf("flush received unfilled stage: %q, %v", got, err)
					}
					if tt.fail == "sync" {
						return failure
					}
					return nil
				},
				discardStage: func(file *os.File) error {
					calls = append(calls, "discard")
					assertOpen(parent, parent)
					assertOpen(file, stage)
					if tt.fail == "discard" {
						return failure
					}
					return nil
				},
				withTarget: func(file *os.File, publish windowsTargetAction) error {
					calls = append(calls, "target")
					assertOpen(file, parent)
					switch tt.name {
					case "parent grants write after verification":
						current.dacl = writable
					case "parent protection changes after verification":
						current.protected = false
					case "parent changes to another valid ACL after verification":
						current.sddl = "different valid descriptor"
					}
					if tt.fail == "target" {
						return failure
					}
					err := publish(nil, nil)
					if err == nil && tt.fail == "target close" {
						return fmt.Errorf("close Windows destination: %w", os.ErrClosed)
					}
					return err
				},
				publish: func(staged, directory, _ *os.File, _ func() error) (bool, error) {
					calls = append(calls, "publish")
					assertOpen(staged, stage)
					assertOpen(directory, parent)
					if tt.fail == "publish" || tt.fail == "discard" {
						return false, failure
					}
					switch tt.fail {
					case "stage close":
						return true, staged.Close()
					case "parent close":
						return true, directory.Close()
					}
					return true, nil
				},
			}
			if tt.name == "first write with a private parent" {
				ops.withTarget = nil
			}
			err := replaceInWindowsDirectory(directory, "mcp.json", testWindowsSID, []byte(content), ops)
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("replace = %v, want %q", err, tt.want)
			}
			if strings.HasSuffix(tt.fail, " close") && (!errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "output was published")) {
				t.Fatalf("post-publication close returned %v", err)
			}
			if got := strings.Join(calls, " "); got != tt.calls {
				t.Fatalf("operations = %q, want %q", got, tt.calls)
			}
			for _, file := range []*os.File{stage, parent} {
				if file != nil {
					if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
						t.Fatalf("leaked file handle %q: %v", file.Name(), err)
					}
				}
			}
		})
	}
}

func TestCheckWindowsMovePath(t *testing.T) {
	const outsider = "S-1-5-11"
	for _, tt := range []struct {
		name, owner string
		mask        uint32
		inheritOnly bool
		allow       bool
	}{
		{name: "outsider owner", owner: outsider},
		{name: "outsider can add a directory", mask: 0x4, allow: true},
		{name: "inherit-only grant", mask: windowsFileAllAccess, inheritOnly: true, allow: true},
		{name: "outsider can set attributes", mask: 0x100},
		{name: "outsider can set extended attributes", mask: 0x10},
		{name: "outsider can delete children", mask: 0x40},
		{name: "outsider can change DACL", mask: 0x40000},
		{name: "outsider can change owner", mask: 0x80000},
		{name: "outsider has generic write", mask: 0x40000000},
		{name: "outsider has generic all", mask: 0x10000000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner := tt.owner
			if owner == "" {
				owner = testWindowsSID
			}
			security := windowsFileSecurity{owner: owner, dacl: windowsDACL{entries: []windowsACE{
				{allow: true, sid: outsider, mask: tt.mask, inheritOnly: tt.inheritOnly},
			}}}
			if err := checkWindowsMovePath(security, testWindowsSID); (err == nil) != tt.allow {
				t.Fatalf("checkWindowsMovePath = %v, want allow = %v", err, tt.allow)
			}
		})
	}
}

func TestRenameWindowsReplacement(t *testing.T) {
	moveFailure := errors.New("MoveFileEx failed")
	for _, tt := range []struct {
		name        string
		exError     error
		moveError   error
		wantMove    bool
		wantPublish bool
	}{
		{name: "Ex success", wantPublish: true},
		{name: "invalid function", exError: syscall.Errno(1), wantMove: true, wantPublish: true},
		{name: "not supported", exError: syscall.Errno(50), wantMove: true, wantPublish: true},
		{name: "invalid parameter", exError: syscall.Errno(87), wantMove: true, wantPublish: true},
		{name: "not implemented", exError: syscall.Errno(120), wantMove: true, wantPublish: true},
		{name: "invalid level", exError: syscall.Errno(124), wantMove: true, wantPublish: true},
		{name: "access denied", exError: syscall.Errno(5)},
		{name: "sharing violation", exError: syscall.Errno(32)},
		{name: "compatibility rename fails", exError: syscall.Errno(50), moveError: moveFailure, wantMove: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			published, err := renameWindowsReplacement(func() error {
				calls = append(calls, "ex")
				if tt.exError != nil {
					return fmt.Errorf("rename: %w", tt.exError)
				}
				return nil
			}, func() (bool, error) {
				calls = append(calls, "move")
				return tt.moveError == nil, tt.moveError
			})
			wantCalls := []string{"ex"}
			if tt.wantMove {
				wantCalls = append(wantCalls, "move")
			}
			if !reflect.DeepEqual(calls, wantCalls) || published != tt.wantPublish || (err == nil) != tt.wantPublish {
				t.Fatalf("rename = (%t, %v), calls = %v, want published = %t with calls %v", published, err, calls, tt.wantPublish, wantCalls)
			}
			if !published && !errors.Is(err, tt.exError) || tt.moveError != nil && !errors.Is(err, tt.moveError) {
				t.Fatalf("rename lost an API error: %v", err)
			}
		})
	}
}

func TestCheckWindowsTargetTrust(t *testing.T) {
	const outsider = "S-1-5-11"
	for _, tt := range []struct {
		name     string
		owner    string
		mask     uint32
		allow    bool
		nullDACL bool
	}{
		{name: "outsider cannot write ACL", owner: testWindowsSID, mask: 0x2, allow: true},
		{name: "outsider can write ACL", owner: testWindowsSID, mask: 0x40000},
		{name: "outsider can change owner", owner: testWindowsSID, mask: 0x80000},
		{name: "outsider has generic all", owner: testWindowsSID, mask: 0x10000000},
		{name: "outsider is owner", owner: outsider},
		{name: "unrestricted DACL", owner: testWindowsSID, nullDACL: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			security := windowsFileSecurity{owner: tt.owner, dacl: windowsDACL{unrestricted: tt.nullDACL,
				entries: []windowsACE{{allow: true, sid: outsider, mask: tt.mask}}}}
			if err := checkWindowsTargetTrust(security, testWindowsSID); (err == nil) != tt.allow {
				t.Fatalf("checkWindowsTargetTrust = %v, want allow = %v", err, tt.allow)
			}
		})
	}
}
