// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// The aggregate tick key and request binding of a secret rotation schedule tick
// are the durable authority that lets a retry reclaim the tick. They are derived
// from the caller's Idempotency-Key, the tenant registration and the route, and
// they gate who may resume the tick. They must stay in the tick's own row: never
// in an event payload, an API response body or a log line (C0543 follow-up).
//
// The scan is static and conservative: in the scheduler's API and store files, a
// value named like the tick key or binding may not appear inside any call that
// builds a payload, a response, an error text or a log record, nor inside an
// events.Event literal. A new use that needs one of those has to change this
// test, which makes the change a deliberate, reviewed one.
func TestSecretRotationTickAuthorityNeverReachesPayloadResponseOrLog(t *testing.T) {
	files := []string{"secret_rotation_scheduler.go", "../store/secret_rotation_schedule_tick.go"}
	sensitive := map[string]bool{
		"outerKey": true, "requestBinding": true, "RequestBinding": true,
		"tickKey": true, "TickKey": true, "OuterKey": true,
	}
	// Selector fields of a tick value that hold the key (IdempotencyKey) are
	// sensitive only through a tick-shaped receiver.
	tickReceivers := map[string]bool{"tick": true, "prepared": true, "claimed": true, "terminal": true, "retained": true}
	sinkNames := map[string]bool{
		"Marshal": true, "MarshalIndent": true, "Encode": true, "writeJSON": true, "writeProblem": true,
		"writeError": true, "errStatus": true, "errStatusFrom": true, "Errorf": true, "Sprintf": true,
		"Sprint": true, "Sprintln": true, "Printf": true, "Println": true, "Fprintf": true, "New": false,
		"Append": true, "Debug": true, "Info": true, "Warn": true, "Error": true, "Log": true,
		"DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true,
		"Fatalf": true, "Logf": true,
	}
	fset := token.NewFileSet()
	derived := false
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		mentions := func(root ast.Node) string {
			found := ""
			ast.Inspect(root, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.Ident:
					if sensitive[v.Name] {
						found = v.Name
					}
				case *ast.SelectorExpr:
					if sensitive[v.Sel.Name] {
						found = v.Sel.Name
					}
					if v.Sel.Name == "IdempotencyKey" {
						if recv, ok := v.X.(*ast.Ident); ok && tickReceivers[recv.Name] {
							found = recv.Name + ".IdempotencyKey"
						}
					}
				}
				return found == ""
			})
			return found
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.FuncDecl:
				// The derivation hashes the key into the binding; that digest, not the
				// key, is what is kept. Its own body is the one place the two meet.
				if v.Name.Name == "secretRotationScheduleTickAuthority" {
					derived = true
					return false
				}
			case *ast.CallExpr:
				name := ""
				switch fn := v.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				if !sinkNames[name] {
					return true
				}
				for _, arg := range v.Args {
					if hit := mentions(arg); hit != "" {
						t.Errorf("%s: %s is passed to %s, which builds a payload, response, error or log line",
							fset.Position(v.Pos()), hit, name)
					}
				}
			case *ast.CompositeLit:
				if sel, ok := v.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Event" {
					if hit := mentions(v); hit != "" {
						t.Errorf("%s: %s is written into an event", fset.Position(v.Pos()), hit)
					}
				}
			}
			return true
		})
	}
	if !derived {
		t.Fatal("secretRotationScheduleTickAuthority was renamed or removed; update the scan")
	}
	// The scan must have looked at something: both files exist and name the values.
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil || len(parsed.Decls) == 0 || !strings.HasSuffix(file, ".go") {
			t.Fatalf("scan input %s unreadable", file)
		}
	}
}
