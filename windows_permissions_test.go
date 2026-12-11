package main

import (
	"errors"
	"os"
	"reflect"
	"strings"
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
