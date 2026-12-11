package main

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The Windows close-result rule requires an error on a failed close of a
// handle to the source, destination, staging file, or any directory in the
// destination chain up to and including the verified parent. Other handles,
// including Go's local time-zone registry keys and handles the Go runtime
// opens for its own use, are outside the rule. This test checks for direct
// uses of the listed os helpers in Windows production files.
func TestWindowsConversionBansUncheckedCloseHelpers(t *testing.T) {
	// Go 1.27.4 os.ReadFile drops the source close. MkdirAll calls Stat
	// and Lstat, whose Windows implementation drops search and file closes.
	banned := map[string]bool{"ReadFile": true, "MkdirAll": true, "Stat": true, "Lstat": true}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	target := build.Default
	target.GOOS = "windows"
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		var windowsFile bool
		for _, arch := range []string{"386", "amd64", "arm64"} {
			target.GOARCH = arch
			match, err := target.MatchFile(".", name)
			if err != nil {
				t.Fatal(err)
			}
			windowsFile = windowsFile || match
		}
		if !windowsFile {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		osImports := make(map[string]bool)
		for _, spec := range file.Imports {
			if path, _ := strconv.Unquote(spec.Path.Value); path != "os" {
				continue
			}
			name := "os"
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name == "." {
				for _, id := range file.Unresolved {
					if banned[id.Name] {
						t.Errorf("%s: unchecked-close helper os.%s", fset.Position(id.Pos()), id.Name)
					}
				}
				continue
			}
			osImports[name] = true
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok && banned[selector.Sel.Name] {
				if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Obj == nil && osImports[pkg.Name] {
					t.Errorf("%s: unchecked-close helper os.%s", fset.Position(selector.Pos()), selector.Sel.Name)
				}
			}
			return true
		})
	}
}
