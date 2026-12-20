// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// MCP uses route.mutation to decide which calls a read-only server may offer.
// An annotated API write handler must not become a read through a second
// registration. Check direct handlers and factories, including aliases and routes
// that a particular build or runtime configuration might hide.
func TestMutationMetadataMatchesDirectAPIHandlers(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := token.NewFileSet()
	writes := map[string]bool{}
	type declaration struct {
		handler  string
		mutation bool
		readOnly bool
		pos      token.Pos
	}
	var routes []declaration
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && apiMutationHandler(fn) {
				writes[fn.Name.Name] = true
			}
		}
		// Some route builders receive the API as a parameter instead of a
		// receiver. Inspect declarations in both places.
		for n := range ast.Preorder(file) {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				continue
			}
			var r declaration
			for _, item := range lit.Elts {
				pair, ok := item.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch {
				case mutationIdent(pair.Key, "handler"):
					handler := pair.Value
					if factory, ok := handler.(*ast.CallExpr); ok {
						handler = factory.Fun
					}
					if sel, ok := handler.(*ast.SelectorExpr); ok {
						r.handler = sel.Sel.Name
						r.pos = pair.Pos()
					}
				case mutationIdent(pair.Key, "mutation"):
					r.mutation = mutationIdent(pair.Value, "true")
				case mutationIdent(pair.Key, "readOnly"):
					r.readOnly = !mutationIdent(pair.Value, "false")
				}
			}
			if r.handler != "" {
				routes = append(routes, r)
			}
		}
	}
	checked := 0
	for _, r := range routes {
		if !writes[r.handler] {
			continue
		}
		checked++
		if !r.mutation || r.readOnly {
			t.Errorf("%s: write handler %s requires mutation: true and must not be read-only", files.Position(r.pos), r.handler)
		}
	}
	if checked == 0 {
		t.Fatal("no direct API mutation registrations found")
	}
	t.Logf("checked %d direct write registrations", checked)
}

func mutationIdent(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name
}

func apiMutationHandler(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Body == nil {
		return false
	}
	recv := fn.Recv.List[0]
	ptr, ok := recv.Type.(*ast.StarExpr)
	if !ok || !mutationIdent(ptr.X, "API") || len(recv.Names) != 1 {
		return false
	}
	if fn.Doc != nil {
		for _, line := range fn.Doc.List {
			if strings.TrimSpace(line.Text) == "//trstctl:mutation" {
				return true
			}
		}
	}
	for n := range ast.Preorder(fn.Body) {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "mutate" && mutationIdent(sel.X, recv.Names[0].Name) {
			return true
		}
	}
	return false
}
