// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

// The list of families that read where a key is held must match the code in
// both directions: a family listed without the method would be shown as
// protected, and one that has it unlisted would order certificates again and
// again for a destination that refuses them.
func TestKeyStorageCensusMatchesTheImplementations(t *testing.T) {
	declared := map[string]bool{}
	files, err := filepath.Glob("*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.Name == "ReadKeyStorage" {
				declared[familyForPackageDir(filepath.Dir(file))] = true
			}
		}
	}
	listed := connector.KeyStorageFamilies()
	for name := range declared {
		if !slices.Contains(listed, name) {
			t.Errorf("connector %q reads where a key is held but is not listed", name)
		}
	}
	for _, name := range listed {
		if !declared[name] {
			t.Errorf("%q is listed but its package declares no ReadKeyStorage", name)
		}
	}
}

func TestKeyRefusalDetailCarriesOnlyClosedWords(t *testing.T) {
	reading := connector.KeyReading{Storage: connector.KeyHardware, Said: connector.KeyInNetworkHSM,
		Device: "f5.example.test:8443", Binding: "the client SSL profile web (slot rsa)", Object: "/Common/web.key"}
	got, ok := connector.ParseKeyRefusalDetail(connector.KeyRefusalDetail(reading))
	if !ok || got != reading {
		t.Fatalf("round trip = %+v %t", got, ok)
	}
	for _, forged := range []connector.KeyReading{
		{Storage: connector.KeySoftware},
		{Storage: connector.KeyHardware, Said: "in a drawer"},
		{Storage: connector.KeyUnknown, Why: "password is hunter2"},
		{Storage: connector.KeyHardware, Said: connector.KeyInFIPSCard, Object: "key\nsecond line"},
	} {
		if _, ok := connector.ParseKeyRefusalDetail(connector.KeyRefusalDetail(forged)); ok {
			t.Errorf("accepted %+v", forged)
		}
	}
}
