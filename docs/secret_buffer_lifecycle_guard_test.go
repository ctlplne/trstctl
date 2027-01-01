// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// These checks protect cleanup properties, rather than a particular method body.
// They inspect executable syntax: quoted or commented copies cannot supply calls.
// Physical release and concurrency behavior are tested by the secret package.
func secretGuardUnparen(expression ast.Expr) ast.Expr {
	for {
		parenthesized, ok := expression.(*ast.ParenExpr)
		if !ok {
			return expression
		}
		expression = parenthesized.X
	}
}

func secretGuardNamed(expression ast.Expr, name string) bool {
	identifier, ok := secretGuardUnparen(expression).(*ast.Ident)
	return ok && identifier.Name == name
}

func secretGuardPath(expression ast.Expr, names ...string) bool {
	if len(names) == 1 {
		return secretGuardNamed(expression, names[0])
	}
	selector, ok := secretGuardUnparen(expression).(*ast.SelectorExpr)
	return ok && selector.Sel.Name == names[len(names)-1] && secretGuardPath(selector.X, names[:len(names)-1]...)
}

func secretGuardReceiver(method *ast.FuncDecl) string {
	if method.Recv == nil || len(method.Recv.List) != 1 || len(method.Recv.List[0].Names) != 1 {
		return ""
	}
	pointer, ok := method.Recv.List[0].Type.(*ast.StarExpr)
	if !ok || !secretGuardNamed(pointer.X, "Buffer") {
		return ""
	}
	return method.Recv.List[0].Names[0].Name
}

func secretGuardMethod(file *ast.File, name string) *ast.FuncDecl {
	for _, declaration := range file.Decls {
		if method, ok := declaration.(*ast.FuncDecl); ok && method.Name.Name == name && secretGuardReceiver(method) != "" {
			return method
		}
	}
	return nil
}

func secretGuardField(file *ast.File, name string) *ast.Field {
	for _, declaration := range file.Decls {
		group, ok := declaration.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, specification := range group.Specs {
			typ, ok := specification.(*ast.TypeSpec)
			if !ok || typ.Name.Name != "Buffer" || typ.Assign.IsValid() {
				continue
			}
			structure, ok := typ.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, field := range structure.Fields.List {
				for _, identifier := range field.Names {
					if identifier.Name == name {
						return field
					}
				}
			}
		}
	}
	return nil
}

func secretGuardCall(expression ast.Expr, receiver string, fields ...string) bool {
	call, ok := secretGuardUnparen(expression).(*ast.CallExpr)
	return ok && !call.Ellipsis.IsValid() && secretGuardPath(call.Fun, append([]string{receiver}, fields...)...)
}

func secretGuardRelease(call *ast.CallExpr, receiver string) string {
	if call.Ellipsis.IsValid() || len(call.Args) != 1 || !secretGuardPath(call.Args[0], receiver, "region") {
		return ""
	}
	if secretGuardNamed(call.Fun, "free") {
		return "free"
	}
	if secretGuardPath(call.Fun, receiver, "release") {
		return "release"
	}
	return ""
}

func secretGuardTrueCall(expression ast.Expr, receiver string, fields ...string) bool {
	call, ok := secretGuardUnparen(expression).(*ast.CallExpr)
	return ok && secretGuardCall(call, receiver, fields...) && len(call.Args) == 1 && secretGuardNamed(call.Args[0], "true")
}

func secretGuardClears(node ast.Node, receiver string) bool {
	clears := false
	ast.Inspect(node, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			for _, left := range node.Lhs {
				if secretGuardPath(left, receiver, "region") {
					clears = true
				}
			}
		case *ast.CallExpr:
			if secretGuardCall(node, receiver, "completed", "Store") {
				clears = true
			}
		}
		return true
	})
	return clears
}

func secretGuardErrorCondition(expression ast.Expr, binding string) bool {
	comparison, ok := secretGuardUnparen(expression).(*ast.BinaryExpr)
	if !ok || comparison.Op != token.NEQ || binding == "" {
		return false
	}
	bound := func(expression ast.Expr) bool {
		identifier, ok := secretGuardUnparen(expression).(*ast.Ident)
		return ok && identifier.Name == binding
	}
	return bound(comparison.X) && secretGuardNamed(comparison.Y, "nil") || bound(comparison.Y) && secretGuardNamed(comparison.X, "nil")
}

func secretGuardEndsOpaqueError(block *ast.BlockStmt) bool {
	if block == nil || len(block.List) == 0 {
		return false
	}
	returned, ok := block.List[len(block.List)-1].(*ast.ReturnStmt)
	if !ok || len(returned.Results) != 1 || !secretGuardNamed(returned.Results[0], "ErrReleaseIncomplete") {
		return false
	}
	valid := true
	ast.Inspect(block, func(node ast.Node) bool {
		if returned, ok := node.(*ast.ReturnStmt); ok {
			valid = valid && len(returned.Results) == 1 && secretGuardNamed(returned.Results[0], "ErrReleaseIncomplete")
		}
		return true
	})
	return valid
}

func secretGuardEmptyRegion(branch *ast.IfStmt, receiver string) bool {
	comparison, ok := secretGuardUnparen(branch.Cond).(*ast.BinaryExpr)
	if !ok || comparison.Op != token.EQL || branch.Else != nil || len(branch.Body.List) == 0 {
		return false
	}
	length, ok := secretGuardUnparen(comparison.X).(*ast.CallExpr)
	zero, zeroOK := secretGuardUnparen(comparison.Y).(*ast.BasicLit)
	if !ok || !secretGuardNamed(length.Fun, "len") || len(length.Args) != 1 || !secretGuardPath(length.Args[0], receiver, "region") || !zeroOK || zero.Kind != token.INT || zero.Value != "0" {
		return false
	}
	returned, ok := branch.Body.List[len(branch.Body.List)-1].(*ast.ReturnStmt)
	return ok && len(returned.Results) == 1 && secretGuardNamed(returned.Results[0], "nil")
}

func secretGuardCleanupFailures(method *ast.FuncDecl) []string {
	receiver := secretGuardReceiver(method)
	var failures []string
	counts := map[string]int{}
	captured := ""
	capturingAssignments := map[*ast.AssignStmt]bool{}
	lastRelease := token.NoPos
	ast.Inspect(method.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		kind := secretGuardRelease(call, receiver)
		if kind == "" {
			return true
		}
		counts[kind]++
		lastRelease = max(lastRelease, call.End())
		assigned := false
		ast.Inspect(method.Body, func(node ast.Node) bool {
			assignment, ok := node.(*ast.AssignStmt)
			if !ok || len(assignment.Rhs) != 1 || assignment.Rhs[0] != call || len(assignment.Lhs) != 1 {
				return true
			}
			identifier, ok := assignment.Lhs[0].(*ast.Ident)
			if ok && identifier.Name != "_" {
				assigned = true
				capturingAssignments[assignment] = true
				if captured != "" && captured != identifier.Name {
					failures = append(failures, "cleanup release paths must share the checked error binding")
				}
				captured = identifier.Name
			}
			return true
		})
		if !assigned {
			failures = append(failures, "cleanup "+kind+" result must be captured")
		}
		return true
	})
	if counts["free"] != 1 || counts["release"] != 1 {
		return append(failures, "cleanup must contain both checked physical release paths")
	}
	// Keep this syntax-only binding local and unambiguous without relying on
	// deprecated ast.Object resolution. One top-level var supplies both branches;
	// declarations or := statements that shadow it are refused.
	declarations := map[*ast.ValueSpec]bool{}
	for _, statement := range method.Body.List {
		if declaration, ok := statement.(*ast.DeclStmt); ok {
			if group, ok := declaration.Decl.(*ast.GenDecl); ok && group.Tok == token.VAR {
				for _, specification := range group.Specs {
					if value, ok := specification.(*ast.ValueSpec); ok && len(value.Names) == 1 && value.Names[0].Name == captured && secretGuardNamed(value.Type, "error") && len(value.Values) == 0 {
						declarations[value] = true
					}
				}
			}
		}
	}
	if len(declarations) != 1 {
		failures = append(failures, "cleanup captured release error must have one local error declaration")
	}
	ast.Inspect(method.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ValueSpec:
			for _, name := range node.Names {
				if name.Name == captured && !declarations[node] {
					failures = append(failures, "cleanup captured release error must not be shadowed")
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, left := range node.Lhs {
					if secretGuardNamed(left, captured) {
						failures = append(failures, "cleanup captured release error must not be shadowed")
					}
				}
			}
		case *ast.Field:
			for _, name := range node.Names {
				if name.Name == captured {
					failures = append(failures, "cleanup captured release error must not be shadowed")
				}
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE && (secretGuardNamed(node.Key, captured) || secretGuardNamed(node.Value, captured)) {
				failures = append(failures, "cleanup captured release error must not be shadowed")
			}
		}
		return true
	})
	// A captured result is evidence only while no other write can replace it.
	// Also forbid taking its address: an indirect reset is not a checked result.
	ast.Inspect(method.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			if !capturingAssignments[node] {
				for _, left := range node.Lhs {
					if identifier, ok := secretGuardUnparen(left).(*ast.Ident); ok && identifier.Name == captured && captured != "" {
						failures = append(failures, "cleanup captured release error must not be overwritten")
					}
				}
			}
		case *ast.IncDecStmt:
			if identifier, ok := secretGuardUnparen(node.X).(*ast.Ident); ok && identifier.Name == captured && captured != "" {
				failures = append(failures, "cleanup captured release error must not be overwritten")
			}
		case *ast.UnaryExpr:
			if identifier, ok := secretGuardUnparen(node.X).(*ast.Ident); ok && identifier.Name == captured && captured != "" && node.Op == token.AND {
				failures = append(failures, "cleanup captured release error must not escape by address")
			}
		}
		return true
	})
	var guard *ast.IfStmt
	for _, statement := range method.Body.List {
		branch, ok := statement.(*ast.IfStmt)
		if ok && branch.Pos() > lastRelease && secretGuardErrorCondition(branch.Cond, captured) && branch.Else == nil && secretGuardEndsOpaqueError(branch.Body) && !secretGuardClears(branch.Body, receiver) {
			guard = branch
		}
	}
	if guard == nil {
		return append(failures, "cleanup nonnil release error must return before region clear or completion")
	}
	regionClear, completed := false, false
	for _, statement := range method.Body.List {
		if statement == guard {
			continue
		}
		if statement.Pos() < guard.End() && secretGuardClears(statement, receiver) {
			branch, ok := statement.(*ast.IfStmt)
			if !ok || statement.End() >= lastRelease || !secretGuardEmptyRegion(branch, receiver) {
				failures = append(failures, "cleanup region clear or completion precedes release error refusal")
			}
		}
		if statement.Pos() > guard.End() {
			if assignment, ok := statement.(*ast.AssignStmt); ok && len(assignment.Lhs) == 1 && len(assignment.Rhs) == 1 && secretGuardPath(assignment.Lhs[0], receiver, "region") && secretGuardNamed(assignment.Rhs[0], "nil") {
				regionClear = true
			}
			if expression, ok := statement.(*ast.ExprStmt); ok && secretGuardTrueCall(expression.X, receiver, "completed", "Store") {
				completed = true
			}
		}
	}
	if !regionClear || !completed {
		failures = append(failures, "cleanup success must clear the region and record completion after the error guard")
	}
	return failures
}

func secretGuardTryFailures(method *ast.FuncDecl, cleanup string) []string {
	receiver := secretGuardReceiver(method)
	var failures []string
	revoke, unlock, returned := token.NoPos, token.NoPos, token.NoPos
	var attempt *ast.IfStmt
	ast.Inspect(method.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && (secretGuardCall(call, receiver, "mu", "Lock") || secretGuardCall(call, receiver, "mu", "RLock")) {
			failures = append(failures, "TryDestroy must not join on a blocking lock")
		}
		return true
	})
	for _, statement := range method.Body.List {
		switch statement := statement.(type) {
		case *ast.ExprStmt:
			if secretGuardTrueCall(statement.X, receiver, "revoked", "Store") {
				revoke = statement.Pos()
			}
		case *ast.IfStmt:
			negated, ok := secretGuardUnparen(statement.Cond).(*ast.UnaryExpr)
			if ok && negated.Op == token.NOT && secretGuardCall(negated.X, receiver, "mu", "TryLock") {
				attempt = statement
			}
		case *ast.DeferStmt:
			if secretGuardCall(statement.Call, receiver, "mu", "Unlock") {
				unlock = statement.Pos()
			}
		case *ast.ReturnStmt:
			if len(statement.Results) == 1 && secretGuardCall(statement.Results[0], receiver, cleanup) {
				returned = statement.Pos()
			}
		}
	}
	if attempt == nil || revoke == token.NoPos || revoke >= attempt.Pos() {
		failures = append(failures, "TryDestroy must revoke before the nonjoining TryLock attempt")
	}
	if attempt == nil || attempt.Else != nil || len(attempt.Body.List) == 0 {
		failures = append(failures, "TryDestroy busy path must return an opaque incomplete error")
	} else {
		last, ok := attempt.Body.List[len(attempt.Body.List)-1].(*ast.ReturnStmt)
		if !ok || len(last.Results) != 1 || !secretGuardNamed(last.Results[0], "ErrReleaseIncomplete") || secretGuardClears(attempt.Body, receiver) {
			failures = append(failures, "TryDestroy busy path must retain the owner and return an opaque incomplete error")
		}
	}
	if attempt == nil || unlock <= attempt.End() || returned <= unlock {
		failures = append(failures, "TryDestroy must defer unlock and return the checked cleanup result")
	}
	return failures
}

func secretBufferLifecycleSourceFailures(source string) []string {
	file, err := parser.ParseFile(token.NewFileSet(), "buffer.go", source, parser.SkipObjectResolution)
	if err != nil {
		return []string{"secret Buffer source cannot be parsed"}
	}
	var failures []string
	for _, name := range []string{"region", "data"} {
		field := secretGuardField(file, name)
		valid := false
		if field != nil {
			slice, ok := field.Type.(*ast.ArrayType)
			valid = ok && slice.Len == nil && secretGuardNamed(slice.Elt, "byte")
		}
		if !valid {
			failures = append(failures, "Buffer."+name+" must remain a byte slice")
		}
	}
	var cleanup *ast.FuncDecl
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || secretGuardReceiver(method) == "" || method.Body == nil {
			continue
		}
		hasRelease := false
		ast.Inspect(method.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok && secretGuardRelease(call, secretGuardReceiver(method)) != "" {
				hasRelease = true
			}
			return true
		})
		if hasRelease {
			if cleanup != nil {
				failures = append(failures, "physical release must stay in one checked cleanup method")
			}
			cleanup = method
		}
	}
	if cleanup == nil {
		failures = append(failures, "cleanup must contain both checked physical release paths")
	} else {
		failures = append(failures, secretGuardCleanupFailures(cleanup)...)
	}
	try := secretGuardMethod(file, "TryDestroy")
	if try == nil || cleanup == nil {
		failures = append(failures, "TryDestroy checked cleanup method is missing")
	} else {
		failures = append(failures, secretGuardTryFailures(try, cleanup.Name.Name)...)
	}
	return failures
}

func requireSecretBufferLifecycleSource(t *testing.T, label, source string) {
	t.Helper()
	for _, failure := range secretBufferLifecycleSourceFailures(source) {
		t.Errorf("%s: %s", label, failure)
	}
}

func secretGuardFixture(t *testing.T, source string, mutate func(*ast.File)) string {
	t.Helper()
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "fixture.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	mutate(file)
	var wire bytes.Buffer
	if err := format.Node(&wire, set, file); err != nil {
		t.Fatal(err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "mutated.go", wire.Bytes(), parser.SkipObjectResolution); err != nil {
		t.Fatalf("invalid syntax in source fixture: %v", err)
	}
	return wire.String()
}

func secretGuardReleaseAssignment(file *ast.File, kind string) *ast.AssignStmt {
	var found *ast.AssignStmt
	ast.Inspect(file, func(node ast.Node) bool {
		assignment, ok := node.(*ast.AssignStmt)
		if ok && len(assignment.Rhs) == 1 {
			if call, ok := assignment.Rhs[0].(*ast.CallExpr); ok && secretGuardRelease(call, "b") == kind {
				found = assignment
			}
		}
		return true
	})
	if found == nil {
		panic("physical release assignment fixture missing")
	}
	return found
}

func secretGuardErrorBranch(file *ast.File) (*ast.FuncDecl, *ast.IfStmt) {
	assignment := secretGuardReleaseAssignment(file, "free")
	binding := assignment.Lhs[0].(*ast.Ident).Name
	for _, declaration := range file.Decls {
		method, ok := declaration.(*ast.FuncDecl)
		if !ok || method.Body == nil {
			continue
		}
		for _, statement := range method.Body.List {
			if branch, ok := statement.(*ast.IfStmt); ok && secretGuardErrorCondition(branch.Cond, binding) {
				return method, branch
			}
		}
	}
	panic("release error branch fixture missing")
}

func TestSecretBufferLifecycleSourceGuardAcceptsReviewedCompletion(t *testing.T) {
	source := read(t, "../internal/crypto/secret/buffer.go")
	if failures := secretBufferLifecycleSourceFailures(source); len(failures) != 0 {
		t.Fatal(failures)
	}
	t.Run("equivalent-format-comments-and-local-error-name", func(t *testing.T) {
		equivalent := secretGuardFixture(t, source, func(file *ast.File) {
			binding := secretGuardReleaseAssignment(file, "free").Lhs[0].(*ast.Ident).Name
			ast.Inspect(file, func(node ast.Node) bool {
				if identifier, ok := node.(*ast.Ident); ok && identifier.Name == binding {
					identifier.Name = "physicalReleaseFailure"
				}
				return true
			})
		})
		equivalent = "// Equivalent source formatting is not custody authority.\n\n" + strings.ReplaceAll(equivalent, "\t", "    ")
		if failures := secretBufferLifecycleSourceFailures(equivalent); len(failures) != 0 {
			t.Fatalf("equivalent source rejected: %v", failures)
		}
	})
}

func TestSecretBufferLifecycleSourceGuardRejectsUnsafeCompletion(t *testing.T) {
	source := read(t, "../internal/crypto/secret/buffer.go")
	if failures := secretBufferLifecycleSourceFailures(source); len(failures) != 0 {
		t.Fatalf("positive source fixture: %v", failures)
	}
	cases := []struct {
		name, reason string
		mutate       func(*ast.File)
	}{
		{"region-string-slice", "Buffer.region", func(file *ast.File) {
			secretGuardField(file, "region").Type = &ast.ArrayType{Elt: ast.NewIdent("string")}
		}},
		{"data-string-slice", "Buffer.data", func(file *ast.File) {
			secretGuardField(file, "data").Type = &ast.ArrayType{Elt: ast.NewIdent("string")}
		}},
		{"free-result-ignored", "free result must be captured", func(file *ast.File) { secretGuardReleaseAssignment(file, "free").Lhs[0] = ast.NewIdent("_") }},
		{"callback-result-ignored", "release result must be captured", func(file *ast.File) { secretGuardReleaseAssignment(file, "release").Lhs[0] = ast.NewIdent("_") }},
		{"failure-guard-disabled", "nonnil release error", func(file *ast.File) {
			_, branch := secretGuardErrorBranch(file)
			branch.Cond = &ast.BinaryExpr{X: branch.Cond, Op: token.LAND, Y: ast.NewIdent("false")}
		}},
		{"physical-release-shadows-checked-error", "captured release error must not be shadowed", func(file *ast.File) {
			assignment := secretGuardReleaseAssignment(file, "free")
			assignment.Tok = token.DEFINE
			name := assignment.Lhs[0].(*ast.Ident).Name
			ast.Inspect(file, func(node ast.Node) bool {
				if block, ok := node.(*ast.BlockStmt); ok {
					var statements []ast.Stmt
					for _, statement := range block.List {
						statements = append(statements, statement)
						if statement == assignment {
							statements = append(statements, &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: []ast.Expr{ast.NewIdent(name)}})
						}
					}
					block.List = statements
				}
				return true
			})
		}},
		{"release-error-reset-before-check", "captured release error must not be overwritten", func(file *ast.File) {
			method, guard := secretGuardErrorBranch(file)
			binding := secretGuardReleaseAssignment(file, "free").Lhs[0].(*ast.Ident)
			reset := &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent(binding.Name)}, Tok: token.ASSIGN, Rhs: []ast.Expr{ast.NewIdent("nil")}}
			var statements []ast.Stmt
			for _, statement := range method.Body.List {
				if statement == guard {
					statements = append(statements, reset)
				}
				statements = append(statements, statement)
			}
			method.Body.List = statements
		}},
		{"region-discard-before-error-check", "precedes release error refusal", func(file *ast.File) {
			method, guard := secretGuardErrorBranch(file)
			var clear ast.Stmt
			for _, statement := range method.Body.List {
				assignment, ok := statement.(*ast.AssignStmt)
				if ok && len(assignment.Lhs) == 1 && secretGuardPath(assignment.Lhs[0], "b", "region") {
					clear = statement
				}
			}
			var statements []ast.Stmt
			for _, statement := range method.Body.List {
				if statement == guard {
					statements = append(statements, clear)
				}
				if statement != clear {
					statements = append(statements, statement)
				}
			}
			method.Body.List = statements
		}},
		{"completion-on-failure", "nonnil release error", func(file *ast.File) {
			method, branch := secretGuardErrorBranch(file)
			for _, statement := range method.Body.List {
				if expression, ok := statement.(*ast.ExprStmt); ok && secretGuardTrueCall(expression.X, "b", "completed", "Store") {
					branch.Body.List = append([]ast.Stmt{statement}, branch.Body.List...)
				}
			}
		}},
		{"try-destroy-blocks-on-lock", "blocking lock", func(file *ast.File) {
			ast.Inspect(secretGuardMethod(file, "TryDestroy").Body, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok && secretGuardCall(call, "b", "mu", "TryLock") {
					call.Fun.(*ast.SelectorExpr).Sel.Name = "Lock"
				}
				return true
			})
		}},
		{"try-destroy-does-not-revoke", "revoke before", func(file *ast.File) {
			ast.Inspect(secretGuardMethod(file, "TryDestroy").Body, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok && secretGuardTrueCall(call, "b", "revoked", "Store") {
					call.Args[0] = ast.NewIdent("false")
				}
				return true
			})
		}},
		{"try-destroy-drops-error", "return the checked cleanup result", func(file *ast.File) {
			method := secretGuardMethod(file, "TryDestroy")
			var statements []ast.Stmt
			for _, statement := range method.Body.List {
				returned, ok := statement.(*ast.ReturnStmt)
				if ok && len(returned.Results) == 1 && secretGuardCall(returned.Results[0], "b", "destroyLocked") {
					statements = append(statements, &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: returned.Results}, &ast.ReturnStmt{Results: []ast.Expr{ast.NewIdent("nil")}})
				} else {
					statements = append(statements, statement)
				}
			}
			method.Body.List = statements
		}},
		{"literal-shadowed-cleanup", "both checked physical release paths", func(file *ast.File) {
			method, _ := secretGuardErrorBranch(file)
			method.Body = &ast.BlockStmt{List: []ast.Stmt{
				&ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: []ast.Expr{&ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(source)}}},
				&ast.ReturnStmt{Results: []ast.Expr{ast.NewIdent("nil")}},
			}}
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			mutated := secretGuardFixture(t, source, test.mutate)
			failures := secretBufferLifecycleSourceFailures(mutated)
			if len(failures) == 0 || !strings.Contains(strings.Join(failures, "\n"), test.reason) {
				t.Fatalf("negative fixture %s did not fail its intended property: %v", test.name, failures)
			}
		})
	}
}
