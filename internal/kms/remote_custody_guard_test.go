// SPDX-License-Identifier: BUSL-1.1

package kms

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRemoteKeyLifecycleInterfaceStaysProviderHeldAndContextBound(t *testing.T) {
	src := readSource(t, "../crypto/backend.go")
	file := parseSource(t, "../crypto/backend.go")
	iface := findInterface(t, file, "RemoteKeyLifecycle")

	assertInterfaceMethod(t, iface, "GenerateManagedKey",
		[]string{"context.Context", "Algorithm"},
		[]string{"Signer", "KeyRef", "error"})
	assertInterfaceMethod(t, iface, "RotateKey",
		[]string{"context.Context", "KeyRef"},
		[]string{"Signer", "KeyRef", "error"})
	assertInterfaceMethod(t, iface, "RevokeKey",
		[]string{"context.Context", "KeyRef"},
		[]string{"error"})
	assertInterfaceMethod(t, iface, "ZeroizeKey",
		[]string{"context.Context", "KeyRef"},
		[]string{"error"})

	assertContains(t, "crypto backend custody comment", src,
		"type KeyRef struct",
		"without exposing\n// any private material",
		"keys live OUTSIDE this process",
		"private key never materializes in the control-plane address space",
		"Each method takes a context so the remote round-trip is cancelable/deadline-\n// bound",
		"ZeroizeKey schedules/performs destruction of ref's key material in the backend")
}

func TestDeviceBackendsKeepOnlyOpaqueSignerHandles(t *testing.T) {
	cases := []struct {
		name     string
		rel      string
		snippets []string
	}{
		{
			name: "tpm",
			rel:  "tpm/tpm.go",
			snippets: []string{
				"type Device interface",
				"CreateKey(alg crypto.Algorithm) (handle string, publicDER []byte, err error)",
				"Sign(handle string, digest []byte, opts crypto.SignOptions) (sig []byte, err error)",
				"handle, pubDER, err := b.dev.CreateKey(alg)",
				"handle string",
				"s.dev.Sign(s.handle, digest, opts)",
				"the private key never leaves the device",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := readSource(t, tc.rel)
			assertContains(t, tc.name, src, tc.snippets...)
			assertNotContains(t, tc.name, src,
				"GenerateLockedKey(",
				"NewLockedSigner",
				"secret.Buffer",
				"privateDER",
				"privateKeyDER")
		})
	}
}

func readSource(t *testing.T, rel string) string {
	t.Helper()
	body, err := os.ReadFile(sourcePath(t, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(body)
}

func parseSource(t *testing.T, rel string) *ast.File {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, sourcePath(t, rel), nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	return file
}

func sourcePath(t *testing.T, rel string) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path: runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(filename), rel)
}

func findInterface(t *testing.T, file *ast.File, name string) *ast.InterfaceType {
	t.Helper()
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != name {
				continue
			}
			iface, ok := ts.Type.(*ast.InterfaceType)
			if !ok {
				t.Fatalf("%s is %T, want interface", name, ts.Type)
			}
			return iface
		}
	}
	t.Fatalf("interface %s not found", name)
	return nil
}

func assertInterfaceMethod(t *testing.T, iface *ast.InterfaceType, method string, params, results []string) {
	t.Helper()
	for _, field := range iface.Methods.List {
		if len(field.Names) != 1 || field.Names[0].Name != method {
			continue
		}
		fn, ok := field.Type.(*ast.FuncType)
		if !ok {
			t.Fatalf("%s is %T, want function", method, field.Type)
		}
		assertSignature(t, method, fn, params, results)
		return
	}
	t.Fatalf("method %s not found", method)
}

func assertSignature(t *testing.T, label string, fn *ast.FuncType, wantParams, wantResults []string) {
	t.Helper()
	if got := fieldTypes(fn.Params); !sameStrings(got, wantParams) {
		t.Fatalf("%s params = %v, want %v", label, got, wantParams)
	}
	if got := fieldTypes(fn.Results); !sameStrings(got, wantResults) {
		t.Fatalf("%s results = %v, want %v", label, got, wantResults)
	}
}

func fieldTypes(fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	var out []string
	for _, field := range fields.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out = append(out, exprString(field.Type))
		}
	}
	return out
}

func exprString(expr ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, token.NewFileSet(), expr); err != nil {
		return "<invalid>"
	}
	return buf.String()
}

func assertContains(t *testing.T, label, src string, snippets ...string) {
	t.Helper()
	for _, snippet := range snippets {
		if !strings.Contains(src, snippet) {
			t.Fatalf("%s: missing source guard %q", label, snippet)
		}
	}
}

func assertNotContains(t *testing.T, label, src string, snippets ...string) {
	t.Helper()
	for _, snippet := range snippets {
		if strings.Contains(src, snippet) {
			t.Fatalf("%s: source must not contain %q", label, snippet)
		}
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
