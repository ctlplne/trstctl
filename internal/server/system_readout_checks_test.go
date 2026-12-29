// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/pluginhost"
)

// System health lists every check of the readiness answer, not a chosen few.
func TestSystemReadoutListsEveryReadinessCheck(t *testing.T) {
	ok := func(context.Context) error { return nil }
	s := &Server{readiness: observ.NewReadiness(observ.NewTracer(nil),
		observ.Check{Name: "db", Probe: ok},
		observ.Check{Name: "ssh_krl", Probe: func(context.Context) error { return errors.New("behind") }},
		observ.Check{Name: "audit_read", Probe: ok},
		observ.Check{Name: "event_key_custody", Probe: ok},
	)}
	got := s.systemReadout(context.Background()).Dependencies
	listed := map[string]bool{}
	for _, dependency := range got {
		listed[dependency.Name] = dependency.Ready
	}
	if len(listed) != 4 || listed["ssh_krl"] || !listed["audit_read"] {
		t.Fatalf("dependencies = %+v, want all four checks with their state", got)
	}
}

// Healthy on the page is healthy for the load balancer: a failed check says no in
// both, a degraded one says yes in both, and each says since when.
func TestSystemReadoutAnswersAsTheLoadBalancerDoes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe error
		ready bool
		state string
	}{
		{"ok", nil, true, "ok"},
		{"degraded", observ.Degraded("shed"), true, "degraded"},
		{"failed", errors.New("down"), false, "failed"},
	} {
		s := &Server{readiness: observ.NewReadiness(observ.NewTracer(nil), observ.Check{Name: "db", Probe: func(context.Context) error { return tc.probe }})}
		response := httptest.NewRecorder()
		s.readiness.Handler()(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		got := s.systemReadout(context.Background())
		if got.Ready == nil || *got.Ready != tc.ready || (response.Code == http.StatusOK) != tc.ready {
			t.Fatalf("%s: ready=%v, /readyz=%d", tc.name, got.Ready, response.Code)
		}
		dependency := got.Dependencies[0]
		if dependency.State != tc.state || !dependency.InReadiness || dependency.Since == nil || dependency.Title != "PostgreSQL database" ||
			dependency.Stops == "" || dependency.Advice == "" || !strings.HasSuffix(dependency.Guide, "#check-database") {
			t.Fatalf("%s: dependency = %+v", tc.name, dependency)
		}
	}
}

// Every check in the code has a plain name, what stops, advice, a place in the
// guide and words in the console.
func TestEveryReadinessCheckHasWords(t *testing.T) {
	names := readinessCheckNames(t)
	if len(names) < 12 {
		t.Fatalf("found only %d checks in the code: %v", len(names), names)
	}
	guide, err := os.ReadFile("../../docs/observability.md")
	if err != nil {
		t.Fatal(err)
	}
	console, err := os.ReadFile("../../web/src/lib/systemChecks.ts")
	if err != nil {
		t.Fatal(err)
	}
	messages, err := os.ReadFile("../../web/src/i18n/messages.ts")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(names, approvalAuthorityDependency) {
		rank := guideRank(name)
		if rank == len(readinessGuides) {
			t.Errorf("check %q has no entry in readinessGuides", name)
			continue
		}
		entry := readinessGuides[rank]
		if entry.title == "" || entry.stops == "" || entry.advice == "" {
			t.Errorf("check %q lacks a title, what stops or advice", name)
		}
		if anchor := "\n### Check: " + strings.ReplaceAll(strings.TrimPrefix(entry.anchor, "check-"), "-", " "); !strings.Contains(strings.ToLower(string(guide)), strings.ToLower(anchor)+"\n") {
			t.Errorf("check %q: docs/observability.md has no heading %q", name, strings.TrimSpace(anchor))
		}
		if !strings.Contains(string(console), "\n  "+name+": {") {
			t.Errorf("check %q has no words in web/src/lib/systemChecks.ts", name)
		}
		for _, sentence := range []string{entry.title, entry.stops, entry.advice} {
			if !strings.Contains(string(messages), "\""+sentence+"\"") {
				t.Errorf("check %q: the console does not say %q", name, sentence)
			}
		}
	}
	if len(readinessGuides) != len(names)+1 {
		t.Errorf("readinessGuides has %d entries for %d checks", len(readinessGuides), len(names)+1)
	}
}

// readinessCheckNames reads every observ.Check that the product code builds.
func readinessCheckNames(t *testing.T) []string {
	t.Helper()
	found := map[string]bool{}
	literal := func(file string, node *ast.CompositeLit) {
		for _, element := range node.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if key, ok := pair.Key.(*ast.Ident); !ok || key.Name != "Name" {
				continue
			}
			value, ok := pair.Value.(*ast.BasicLit)
			if !ok {
				t.Errorf("%s names a readiness check with something else than a string literal", file)
				continue
			}
			name, err := strconv.Unquote(value.Value)
			if err != nil {
				t.Fatal(err)
			}
			found[name] = true
		}
	}
	isCheck := func(expr ast.Expr) bool {
		selector, ok := expr.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Check" {
			return false
		}
		pkg, ok := selector.X.(*ast.Ident)
		return ok && pkg.Name == "observ"
	}
	for _, root := range []string{"../../internal", "../../cmd", "../../ee"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // a source copy without the paid folder
			}
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				composite, ok := node.(*ast.CompositeLit)
				if !ok {
					return true
				}
				if isCheck(composite.Type) {
					literal(path, composite)
				}
				if list, ok := composite.Type.(*ast.ArrayType); ok && isCheck(list.Elt) {
					for _, element := range composite.Elts {
						if item, ok := element.(*ast.CompositeLit); ok {
							literal(path, item)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// The admitted modules show what admission verified and what they may do.
func TestSystemReadoutListsAdmittedModules(t *testing.T) {
	grant := pluginhost.NewGrant(pluginhost.CapHTTP).WithPathPrefix(pluginhost.CapHTTP, "appliance.example:443").WithCredentials("basic")
	s := &Server{plugins: &PluginManager{
		caBindings: map[string]config.PluginCABinding{"issuer": {TenantID: "tenant-a"}},
		admitted: []admittedModule{{
			id:         pluginhost.ModuleID{Kind: pluginhost.KindCA, Name: "issuer", Version: "1.2.0"},
			provenance: pluginhost.Provenance{Digest: "sha256:aa", Publisher: "sha256:bb"}, grant: grant,
		}},
	}}
	got := s.extensions()
	want := api.SystemExtension{Name: "issuer", Kind: api.ExtensionCertificateAuthority, Version: "1.2.0", Digest: "sha256:aa",
		Publisher: "sha256:bb", Rights: []string{string(pluginhost.CapHTTP)}, TenantID: "tenant-a",
		Limits: []string{string(pluginhost.CapHTTP) + " only for appliance.example:443", "credentials the server may add: basic"}}
	if len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Fatalf("extensions = %+v", got)
	}
}
