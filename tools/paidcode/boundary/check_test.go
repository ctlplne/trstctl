// SPDX-License-Identifier: BUSL-1.1

package boundary

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/license"
)

const repoRoot = "../../.."

// TestRepositoryList is the check itself: it fails the build when paid code is
// outside ee/ without an entry, a listed path is gone, or a feature is missing.
func TestRepositoryList(t *testing.T) {
	if _, err := os.Stat(filepath.Join(repoRoot, "ee")); os.IsNotExist(err) {
		t.Skip("the list names files under ee/, which this copy of the source does not have")
	}
	list, err := Load(filepath.Join(repoRoot, ListPath))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Check(list, ProductOptions(repoRoot, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	page, err := os.ReadFile(filepath.Join(repoRoot, PagePath))
	if err != nil {
		t.Fatal(err)
	}
	if string(page) != string(Page(list)) {
		t.Errorf("%s is out of date; run go run ./tools/paidcode", PagePath)
	}
}

// Every feature constant of the license package has its name here, so a new
// feature cannot slip past the constant signal.
func TestConstantNamesMatchLicensePackage(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot, "internal/license/license.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if ident, ok := spec.Type.(*ast.Ident); ok && ident.Name == "Feature" && len(spec.Names) == 1 && len(spec.Values) == 1 {
			if lit, ok := spec.Values[0].(*ast.BasicLit); ok {
				declared[strings.Trim(lit.Value, `"`)] = spec.Names[0].Name
			}
		}
		return true
	})
	got := map[string]string{}
	for f, name := range constantNames {
		got[string(f)] = name
	}
	if !maps.Equal(declared, got) {
		t.Fatalf("constantNames differs from internal/license:\n declared %v\n here     %v", declared, got)
	}
	for _, f := range license.AllFeatures() {
		if constantNames[f] == "" {
			t.Errorf("feature %s has no constant name", f)
		}
	}
}

// fixture is a small tree with one paid feature, used by the forged cases.
type fixture struct {
	root  string
	list  *List
	opts  Options
	files map[string]string
}

func newFixture() *fixture {
	return &fixture{
		files: map[string]string{
			"ee/vault/vault.go":       "package vault\n",
			"internal/safe/safe.go":   "package safe\n\nimport \"trstctl.com/trstctl/internal/license\"\n\nvar _ = license.FeatureBYOK\n",
			"internal/safe/drv.go":    "package safe\n",
			"internal/drivers/x/x.go": "package x\n",
			"internal/api/routes.go":  "package api\n\nvar route = \"GET /api/v1/keys\"\n",
		},
		list: &List{Format: Format, Features: map[string]*Feature{
			"byok": {
				PaidCode: []string{"ee/vault"},
				Signals:  Signals{Routes: []string{"/api/v1/keys"}, Imports: []string{"example.com/hsm"}, Names: []string{"--kms"}},
				Outside: []Entry{
					{Path: "internal/safe/safe.go", State: StateStays, Reason: "shared", Covers: []string{"license.FeatureBYOK"}},
					{Path: "internal/api/routes.go", State: StateStays, Reason: "route table", Covers: []string{"GET /api/v1/keys"}},
					{Path: "internal/drivers", State: StateMovesSoon, Order: "provider services", Reason: "moving"},
				},
			},
		}},
		opts: Options{Features: []string{"byok"}, Constants: map[string]string{"byok": "FeatureBYOK"}},
	}
}

func (f *fixture) check(t *testing.T) []string {
	t.Helper()
	f.root = t.TempDir()
	for name, body := range f.files {
		path := filepath.Join(f.root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.opts.Root = f.root
	findings, err := Check(f.list, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func TestCleanFixture(t *testing.T) {
	if got := newFixture().check(t); len(got) != 0 {
		t.Fatalf("clean fixture has findings: %v", got)
	}
}

func TestForgedAndStaleCases(t *testing.T) {
	byok := func(f *fixture) *Feature { return f.list.Features["byok"] }
	cases := []struct {
		name   string
		change func(f *fixture)
		want   string
	}{
		{"feature without an entry", func(f *fixture) { f.opts.Features = append(f.opts.Features, "metering") },
			"feature metering of the license table has no entry"},
		{"entry for an unknown feature", func(f *fixture) { f.list.Features["ghost"] = &Feature{NoCode: "x"} },
			"entry ghost names a feature"},
		{"listed path gone", func(f *fixture) { delete(f.files, "internal/drivers/x/x.go") },
			"internal/drivers is gone"},
		{"ee path gone", func(f *fixture) { byok(f).PaidCode = []string{"ee/gone"} },
			"ee/gone is gone"},
		{"paid code listed outside ee", func(f *fixture) { byok(f).PaidCode = []string{"internal/safe"} },
			"is not under ee/"},
		{"ee file listed as outside", func(f *fixture) { byok(f).Outside[0].Path = "ee/vault/vault.go" },
			"is under ee/"},
		{"no reason", func(f *fixture) { byok(f).Outside[0].Reason = " " }, "needs a reason"},
		{"unknown state", func(f *fixture) { byok(f).Outside[0].State = "later" }, "has the state"},
		{"unknown order", func(f *fixture) { byok(f).Outside[2].Order = "ee-x" }, "unknown order"},
		{"new file using the constant", func(f *fixture) {
			f.files["internal/new/new.go"] = f.files["internal/safe/safe.go"]
		}, "internal/new/new.go looks like paid code of byok (license.FeatureBYOK)"},
		{"new file importing a paid dependency", func(f *fixture) {
			f.files["internal/new/new.go"] = "package n\n\nimport _ \"example.com/hsm/v2\"\n"
		}, "import example.com/hsm/v2"},
		{"new file importing a package that moves soon", func(f *fixture) {
			f.files["internal/new/new.go"] = "package n\n\nimport _ \"trstctl.com/trstctl/internal/drivers/x\"\n"
		}, "import trstctl.com/trstctl/internal/drivers/x"},
		{"new route under a paid prefix", func(f *fixture) {
			f.files["internal/api/routes.go"] += "var more = \"POST /api/v1/keys/rotate\"\n"
		}, "new paid signal of byok (POST /api/v1/keys/rotate)"},
		{"console module calling a paid route", func(f *fixture) {
			f.files["web/src/pages/Keys.tsx"] = "export const load = () => req(`/api/v1/keys/${id}`);\n"
		}, "web/src/pages/Keys.tsx looks like paid code of byok"},
		{"command flag", func(f *fixture) { f.files["cmd/x/main.go"] = "package main\n\nvar f = \"--kms\"\n" },
			"cmd/x/main.go looks like paid code of byok (--kms)"},
		{"package named like one under ee", func(f *fixture) { f.files["internal/vault/v.go"] = "package vault\n" },
			"a package named \"vault\""},
		{"stale cover", func(f *fixture) { f.files["internal/api/routes.go"] = "package api\n" },
			"no longer carries GET /api/v1/keys"},
		{"unfinished move in a release candidate", func(f *fixture) { f.opts.Release = true },
			"release candidate: internal/drivers of byok still has to move"},
		{"planned feature in a release candidate", func(f *fixture) {
			f.list.Features["search"] = &Feature{Planned: "console panels"}
			f.opts.Release = true
		}, "feature search is still planned"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.change(f)
			got := f.check(t)
			if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, tc.want) }) {
				t.Fatalf("want a finding containing %q, got %v", tc.want, got)
			}
		})
	}
}

// What the check does not read: tests, the attach files, trees kept in Core by
// rule, and words in comments.
func TestNotPaidCode(t *testing.T) {
	f := newFixture()
	f.files["internal/new/new_test.go"] = "package n\n\nvar r = \"/api/v1/keys\"\n"
	f.files["cmd/trstctl/ee_attach.go"] = "package main\n\nvar r = \"/api/v1/keys\"\n"
	f.files["internal/api/note.go"] = "package api\n\n// see /api/v1/keys\n"
	f.files["web/src/pages/Note.tsx"] = "// \"/api/v1/keys\"\nexport const x = 1;\n"
	f.files["internal/projections/p.go"] = "package projections\n\nvar r = \"/api/v1/keys\"\n"
	f.list.CoreAlways = []CoreRule{{Path: "internal/projections", Reason: "replay"}}
	if got := f.check(t); len(got) != 0 {
		t.Fatalf("findings: %v", got)
	}
}

func TestLoadRefusesUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.yaml")
	if err := os.WriteFile(path, []byte("format: "+Format+"\nfeatures: {}\nextra: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("unknown key accepted")
	}
}
