// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The gate is where the lifecycle rule and the second person are asked. A new
// caller has to be listed here. A caller that holds a certificate request also
// gets a row in TestServedEveryWayInGivesTheLifecycleRuleTheSameInput
// (internal/server), so that the rule reads the same input from it.
func TestEveryGateCallerIsListed(t *testing.T) {
	want := []string{
		// hold a certificate request: each has its row in the table test
		"admitExternalCAIssue", "authorizePKIRequest", "estEnrollmentAdmission", "executeIdentityTransition", "issueManagedLeaf",
		// name an identity or a certificate that is already recorded
		"checkBulkRevocation", "gateTransitionDecision", "refuseUnboundEndpointIssuance",
		// the gate's own forwarding
		"CheckProtocolIssue", "check", "checkWithApproval", "checkWithApprovalScope",
	}
	gate := map[string]bool{"check": true, "checkWithApproval": true, "checkWithApprovalScope": true,
		"checkWithApprovalScopeAttrs": true, "CheckProtocolIssue": true}
	var got []string
	for _, dir := range []string{".", "../server"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				function, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(function, func(node ast.Node) bool {
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !gate[selector.Sel.Name] {
						return true
					}
					// Other types have a method called check; the gate's receivers are these.
					if receiver, ok := selector.X.(*ast.Ident); selector.Sel.Name == "check" && (!ok || receiver.Name != "g" && receiver.Name != "gate") {
						return true
					}
					got = append(got, function.Name.Name)
					return true
				})
			}
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	got, want = slices.Compact(got), slices.Compact(want)
	if !slices.Equal(got, want) {
		t.Fatalf("callers of the gate:\n got %v\nwant %v", got, want)
	}
}
