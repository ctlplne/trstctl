// SPDX-License-Identifier: BUSL-1.1

// Package licensegate enforces the AN-9 rule that license checks are not
// scattered through the product: a call to (*license.Manager).Has, Mode or
// State is reported unless the calling file is on the reviewed allowlist below.
//
// AGENTS.md AN-9: "The only lic.Has(feature) construction checks belong in
// attachEE, one block per feature." The core families (PQC, PCAS, AGID, XREC,
// VDEC) take no license gate at all, so a handler, store or engine that asks the
// manager for a feature is either a regression that gates a free capability or
// a commercial check that belongs at the attach seam. Both are reported here.
//
// Method values (m.Has passed as a func) count as uses. _test.go files are
// exempt: tests build licenses and probe the gates on purpose. The only
// exemptions are the entries in allowedPaths, each carrying its reason; a
// trailing slash names a directory. There is deliberately no suppression comment.
package licensegate

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const (
	modulePath  = "trstctl.com/trstctl"
	licensePkg  = modulePath + "/internal/license"
	managerType = "Manager"
)

// checkedMethods are the (*license.Manager) methods that decide what a
// deployment may do.
var checkedMethods = map[string]bool{"Has": true, "Mode": true, "State": true}

// allowedPaths lists the repository-relative files (or directories, with a
// trailing slash) that may call the checked methods, each with its reason.
var allowedPaths = map[string]string{
	"cmd/trstctl/ee_attach.go":           "the one tagged attach seam: one lic.Has(feature) block per licensed capability (AN-9)",
	"cmd/trstctl-signer/ee_attach.go":    "the signer's tagged attach seam (AN-9)",
	"internal/license/":                  "the license package itself: it defines the tier/feature table and the checks",
	"ee/":                                "proprietary code: internal defense-in-depth re-checks behind the attach seam",
	"internal/api/editions.go":           "display only: GET /v1/editions reports the posture and gates nothing",
	"internal/api/capabilities.go":       "display only: the capabilities report states what the license entitles",
	"internal/api/enterprise_support.go": "display only: reports the support entitlement; enforcement is at the attach seam",
	"internal/api/managed_offering.go":   "display only: reports the managed-offering posture; enforcement is at the attach seam",
	"internal/api/paid_addresses.go":     "display only: names the license that an address needs which nothing answers here; the routes are mounted at the attach seam",
	"internal/api/api.go":                "requireWritableCommercialLicense: makes licensed (ee) routes read-only after expiry; core routes are outside it",
	"internal/server/run.go":             "startup log line reporting the license tier and state; gates nothing",
	"internal/editionledger/":            "display and evidence: records the edition posture for the ledger and gates nothing",
	"cmd/trstctl-license/":               "the license issuing and inspection tool, not part of the served product",
}

// Analyzer reports license checks outside the allowlist.
var Analyzer = &analysis.Analyzer{
	Name: "licensegate",
	Doc:  "AN-9: (*license.Manager).Has/Mode/State may be called only from the attach seams, internal/license, ee/ and the reviewed display-only files.",
	Run:  run,
}

func run(pass *analysis.Pass) (interface{}, error) {
	if !strings.HasPrefix(pass.Pkg.Path(), modulePath) {
		return nil, nil
	}
	for _, file := range pass.Files {
		filename := filepath.ToSlash(pass.Fset.File(file.Pos()).Name())
		if strings.HasSuffix(filename, "_test.go") {
			continue
		}
		rel := repoRelative(pass.Pkg.Path(), filename)
		if allowed(rel) {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !checkedMethods[sel.Sel.Name] {
				return true
			}
			if isManagerMethod(pass.TypesInfo.Uses[sel.Sel]) {
				pass.Reportf(sel.Sel.Pos(),
					"(*license.Manager).%s called in %s: license checks belong only at the attach seam (cmd/trstctl/ee_attach.go, one block per feature); "+
						"core families take no license gate (AN-9). A display-only or defense-in-depth use needs a reasoned entry in licensegate.allowedPaths",
					sel.Sel.Name, rel)
			}
			return true
		})
	}
	return nil, nil
}

func isManagerMethod(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != licensePkg {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	recv := sig.Recv().Type()
	if ptr, ok := recv.(*types.Pointer); ok {
		recv = ptr.Elem()
	}
	named, ok := recv.(*types.Named)
	return ok && named.Obj().Name() == managerType
}

func allowed(rel string) bool {
	for path := range allowedPaths {
		if rel == path || (strings.HasSuffix(path, "/") && strings.HasPrefix(rel, path)) {
			return true
		}
	}
	return false
}

// repoRelative derives the repository-relative file name from the package
// import path, so host directory names never decide the classification.
func repoRelative(pkgPath, filename string) string {
	rel := strings.Trim(strings.TrimPrefix(pkgPath, modulePath), "/")
	rel = strings.TrimSuffix(strings.TrimSuffix(rel, ".test"), "_test")
	if rel == "" {
		return filepath.Base(filename)
	}
	return rel + "/" + filepath.Base(filename)
}
