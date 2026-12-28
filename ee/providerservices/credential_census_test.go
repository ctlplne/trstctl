// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CR-008: a Provider target's credential is the operator's own, so it may name a
// file or an environment variable. That reading stays in one resolver, and only
// the four delivery files call it: no tenant-authored reference reaches it.
func TestProviderCredentialReadsStayInTheResolver(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	callers := []string{"billing_sync.go", "psa_tickets.go", "rmm.go", "doc_records.go"}
	calls := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					if x.Name == "resolveDeploymentCredentialRef" && (fn == nil || fn.Name != x) {
						calls++
						if !slices.Contains(callers, name) {
							t.Errorf("%s uses the deployment credential resolver", name)
						}
					}
				case *ast.SelectorExpr:
					pkg, ok := x.X.(*ast.Ident)
					if ok && pkg.Name == "os" && (strings.Contains(x.Sel.Name, "Env")) &&
						(fn == nil || fn.Name.Name != "resolveDeploymentCredentialRef") {
						t.Errorf("%s reads the environment outside the resolver (os.%s)", name, x.Sel.Name)
					}
				}
				return true
			})
		}
	}
	if calls < len(callers) {
		t.Fatalf("the census saw %d credential reads, want at least %d; it lost track of them", calls, len(callers))
	}
}
