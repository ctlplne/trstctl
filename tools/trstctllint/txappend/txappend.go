// SPDX-License-Identifier: BUSL-1.1

// Package txappend implements the staged-append rule (AN-2, event ingress): a
// producer that holds a SQL transaction must append its event with the context
// that transaction's event scope bound.
//
// In the served binary every ordinary core event is staged: the append
// admission projects the event's read-model change inside the producer's tenant
// transaction, which it borrows from the context (store.WithTenantEvent binds it).
// A handler that opens a plain transaction (WithTenant, WithTenantProjection, ...),
// takes a row or advisory lock in it, and then appends with an unbound context
// makes the staging projection run on a SECOND pooled session. If that projection
// needs the lock the first session holds, the request waits for its own
// transaction until the datastore deadline and answers 503 "datastore is busy".
// The ordinary served-test harness used to skip staging, so it never saw this.
//
// Two shapes are reported:
//
//   - an event append (events.Log.Append / Import / AppendAtStreamPosition /
//     AppendAtSubjectPosition, or any function that reaches one) lexically inside
//     a function literal that takes a pgx.Tx and is passed to a call that is not a
//     recognized event-transaction binder: the append runs outside the
//     transaction's event scope;
//   - the same append inside a binder callback (store.WithTenantEvent,
//     WithMachineAuthMethodAdmissionEventTx, orchestrator.withTenantCommand)
//     whose context argument is rooted in a variable declared outside the
//     callback, i.e. not the context the binder handed in.
//
// The remedy is store.WithTenantEvent and passing its context to the append. There
// is deliberately no suppression comment; the only exemptions are entries in
// allowedSites, reviewed in this file, and the list starts empty. Appends
// through an interface method other than Append are not tracked (the facts follow
// static callees and interface methods that have the Append signature).
package txappend

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const (
	pgxPkgPath  = "github.com/jackc/pgx/v5"
	storeSuffix = "/internal/store"
	orchSuffix  = "/internal/orchestrator"
)

// appendNames are the event-log methods that publish an event.
var appendNames = map[string]bool{
	"Append": true, "AppendAtStreamPosition": true, "AppendAtSubjectPosition": true, "Import": true,
}

// binders hand their callback a context bound to the open event transaction.
// key: package path suffix + "." + function name.
var binders = map[string]bool{
	storeSuffix + ".WithTenantEvent":                       true,
	storeSuffix + ".WithMachineAuthMethodAdmissionEventTx": true,
	orchSuffix + ".withTenantCommand":                      true,
	// TenantCommand is withTenantCommand for attached code.
	orchSuffix + ".TenantCommand": true,
	// requestConnectorRollback forwards the context withTenantCommand bound to
	// its record callback.
	orchSuffix + ".requestConnectorRollback": true,
}

// keyStateGrants lend an exclusive key-state transaction to one key-state event
// append. Those events (events.RequiresExclusiveKeyStateAdmission) are not
// staged by the append admission, so an append inside their callback does not
// run a projection preview on a second session and is out of this rule.
var keyStateGrants = map[string]bool{
	storeSuffix + ".WithKeyStateSnapshotEvent":  true,
	storeSuffix + ".WithRewrapCoordinatorEvent": true,
}

// allowedSites exempts a function (qualified "pkgpath.Func" or
// "pkgpath.(*Type).Method") from the plain-transaction rule. It starts empty: a
// site belongs here only with a written proof that its event's projection can
// never wait on a lock its own transaction holds.
var allowedSites = map[string]string{}

type appendsFact struct{}

func (*appendsFact) AFact() {}

func (*appendsFact) String() string { return "reaches an event append" }

// Analyzer enforces the rule above.
var Analyzer = &analysis.Analyzer{
	Name:      "txappend",
	Doc:       "an event append under an open SQL transaction must use the context bound by store.WithTenantEvent (staged append admission would otherwise deadlock on its own locks).",
	FactTypes: []analysis.Fact{new(appendsFact)},
	Run:       run,
}

func run(pass *analysis.Pass) (interface{}, error) {
	decls := map[*types.Func]*ast.FuncDecl{}
	for _, f := range pass.Files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				if obj, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func); ok {
					decls[obj] = fd
				}
			}
		}
	}
	appenders := map[*types.Func]bool{}
	isAppender := func(fn *types.Func) bool {
		if fn == nil {
			return false
		}
		if isPrimitive(fn) || appenders[fn] {
			return true
		}
		var fact appendsFact
		return pass.ImportObjectFact(fn, &fact)
	}
	for changed := true; changed; {
		changed = false
		for obj, fd := range decls {
			if appenders[obj] || usesKeyStateGrant(pass, fd) {
				// A function that publishes through a key-state grant appends an
				// unstaged key-state event; its callers are out of the rule.
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if appenders[obj] {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if isAppender(callee(pass, call)) {
					appenders[obj] = true
					changed = true
					return false
				}
				if isKeyStateGrant(callee(pass, call)) {
					return false // its callback appends an unstaged key-state event
				}
				return true
			})
		}
	}
	for obj := range appenders {
		pass.ExportObjectFact(obj, &appendsFact{})
	}
	for obj, fd := range decls {
		if _, ok := allowedSites[qualified(obj)]; ok {
			continue
		}
		if strings.HasSuffix(pass.Fset.File(fd.Pos()).Name(), "_test.go") {
			continue // tests build lock scenarios on purpose
		}
		walk(pass, fd.Body, nil, isAppender, boundByBind(pass, fd))
	}
	return nil, nil
}

// region is one enclosing callback that holds a transaction.
type region struct {
	bound bool          // callback of a binder: its first context parameter is bound
	scope ast.Node      // the function literal
	pos   token.Pos     // start of the literal
	end   token.Pos     // end of the literal
	call  *ast.CallExpr // the call receiving the literal
}

func walk(pass *analysis.Pass, root ast.Node, stack []region, isAppender func(*types.Func) bool, bound map[types.Object]bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if target := callee(pass, call); isAppender(target) && len(stack) > 0 {
			check(pass, call, target, stack[len(stack)-1], bound)
		}
		fn := callee(pass, call)
		if isKeyStateGrant(fn) {
			return false
		}
		for _, e := range append([]ast.Expr{call.Fun}, call.Args...) {
			lit, ok := e.(*ast.FuncLit)
			if ok && takesTx(pass, lit) {
				next := append(append([]region{}, stack...), region{
					bound: isBinder(fn), scope: lit, pos: lit.Pos(), end: lit.End(), call: call,
				})
				walk(pass, lit.Body, next, isAppender, bound)
				continue
			}
			walk(pass, e, stack, isAppender, bound)
		}
		return false
	})
}

func check(pass *analysis.Pass, call *ast.CallExpr, target *types.Func, r region, bound map[types.Object]bool) {
	if !r.bound {
		if usesBound(pass, call, bound) {
			return
		}
		pass.Reportf(call.Pos(),
			"%s appends an event inside a plain SQL transaction callback: the served log stages the event's projection on a second session that can wait on this transaction's locks; open it with store.WithTenantEvent and pass the bound context",
			target.Name())
		return
	}
	for _, a := range call.Args {
		tv, ok := pass.TypesInfo.Types[a]
		if !ok || !isContext(tv.Type) {
			continue
		}
		if outside := rootOutside(pass, a, r); outside != "" {
			pass.Reportf(call.Pos(),
				"%s appends an event with context %q, which is declared outside the event-transaction callback; use the context the binder passed in",
				target.Name(), outside)
		}
		return
	}
}

// boundByBind collects the contexts a function obtained from
// store.BindTenantEventTx, the form for a transaction that a barrier or fence
// helper opened.
func boundByBind(pass *analysis.Pass, fd *ast.FuncDecl) map[types.Object]bool {
	out := map[types.Object]bool{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		if fn := callee(pass, call); fn == nil || fn.Name() != "BindTenantEventTx" {
			return true
		}
		if id, ok := as.Lhs[0].(*ast.Ident); ok {
			if obj := pass.TypesInfo.Defs[id]; obj != nil {
				out[obj] = true
			} else if obj := pass.TypesInfo.Uses[id]; obj != nil {
				out[obj] = true
			}
		}
		return true
	})
	return out
}

func usesBound(pass *analysis.Pass, call *ast.CallExpr, bound map[types.Object]bool) bool {
	found := false
	for _, a := range call.Args {
		tv, ok := pass.TypesInfo.Types[a]
		if !ok || !isContext(tv.Type) {
			continue
		}
		ast.Inspect(a, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && bound[pass.TypesInfo.Uses[id]] {
				found = true
			}
			return !found
		})
		break
	}
	return found
}

// rootOutside names an identifier in the context expression that is declared
// outside the callback ("" when every identifier is local to it).
func rootOutside(pass *analysis.Pass, e ast.Expr, r region) string {
	name := ""
	ast.Inspect(e, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || name != "" {
			return name == ""
		}
		obj, ok := pass.TypesInfo.Uses[id].(*types.Var)
		if !ok || obj.IsField() {
			return true
		}
		if isContext(obj.Type()) && (obj.Pos() < r.pos || obj.Pos() >= r.end) {
			name = id.Name
		}
		return true
	})
	return name
}

func takesTx(pass *analysis.Pass, lit *ast.FuncLit) bool {
	sig, ok := pass.TypesInfo.TypeOf(lit).(*types.Signature)
	if !ok {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if isPgxTx(sig.Params().At(i).Type()) {
			return true
		}
	}
	return false
}

func isPgxTx(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Name() == "Tx" && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == pgxPkgPath
}

func isContext(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Name() == "Context" && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "context"
}

func isEvent(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Name() == "Event"
}

// isPrimitive reports an event-log publish method by shape: a method named
// Append/Import/... taking (context.Context, Event, ...) and returning
// (Event, error). Shape, not receiver, so a sink interface counts too.
func isPrimitive(fn *types.Func) bool {
	if !appendNames[fn.Name()] {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || sig.Params().Len() < 2 || sig.Results().Len() != 2 {
		return false
	}
	return isContext(sig.Params().At(0).Type()) && isEvent(sig.Params().At(1).Type()) && isEvent(sig.Results().At(0).Type())
}

func usesKeyStateGrant(pass *analysis.Pass, fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isKeyStateGrant(callee(pass, call)) {
			found = true
		}
		return !found
	})
	return found
}

func isBinder(fn *types.Func) bool { return inSet(fn, binders) }

func isKeyStateGrant(fn *types.Func) bool { return inSet(fn, keyStateGrants) }

func inSet(fn *types.Func, set map[string]bool) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	path := fn.Pkg().Path()
	for key := range set {
		i := strings.LastIndex(key, ".")
		if fn.Name() == key[i+1:] && strings.HasSuffix(path, key[:i]) {
			return true
		}
	}
	return false
}

func callee(pass *analysis.Pass, call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch f := call.Fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	case *ast.IndexExpr:
		if i, ok := f.X.(*ast.Ident); ok {
			id = i
		}
	}
	if id == nil {
		return nil
	}
	fn, ok := pass.TypesInfo.Uses[id].(*types.Func)
	if !ok {
		return nil
	}
	if o := fn.Origin(); o != nil {
		return o
	}
	return fn
}

func qualified(fn *types.Func) string {
	return fn.FullName()
}
