// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// decodeJSON cannot refuse an unknown field of a body that is read raw: encoding/json ignores
// that rule for a raw message. A handler that reads one raw has to decode it strictly.
func TestNoRawRequestBodyIsDecodedLeniently(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// These hand the raw body on to a decoder that refuses unknown fields itself, or keep a
	// document of another format as it is.
	elsewhere := map[string]string{
		"decodeDeploymentTargetRequest": "parseDeploymentTargetRequestIn",
		"decodeEndpointBindingRequest":  "parseEndpointBindingRequestIn",
	}
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			var source strings.Builder
			if err := printer.Fprint(&source, set, function.Body); err != nil {
				t.Fatal(err)
			}
			text := source.String()
			if !strings.Contains(text, "var raw json.RawMessage") || !strings.Contains(text, "&raw)") || !strings.Contains(text, "json.Unmarshal(raw, &") {
				continue
			}
			found++
			if !strings.Contains(text, "decodeStrictRaw(") && !strings.Contains(text, elsewhere[function.Name.Name]+"(") {
				t.Errorf("%s: %s reads the body raw and decodes it without decodeStrictRaw", name, function.Name.Name)
			}
		}
	}
	if found < 10 {
		t.Fatalf("found %d handlers that read a raw body; the check no longer sees them", found)
	}
}
