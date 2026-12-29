// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// The archives, packages and images are built where no npm package is installed. What the
// console holds comes from the console's own build, and that is the build of this source.
func TestConsolePackagesComeFromTheBuiltConsole(t *testing.T) {
	packages, err := consolePackages(root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "web/package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, p := range packages {
		named[p.name] = true
		if locked := lock.Packages["node_modules/"+p.name].Version; locked != p.version {
			t.Errorf("the console was built with %s %s, and web/package-lock.json names %q: run make web", p.name, p.version, locked)
		}
		for file, text := range p.texts {
			if strings.TrimSpace(text) == "" {
				t.Errorf("%s: %s is empty", p.name, file)
			}
		}
	}
	for _, want := range []string{"react", "react-dom", "tailwindcss", "zod"} {
		if !named[want] {
			t.Errorf("the notices of the console do not name %s", want)
		}
	}
}

func TestConsolePackagesRefuseWhatNamesNothing(t *testing.T) {
	for name, body := range map[string]string{
		"no console":      "",
		"an empty list":   "[]",
		"no license text": `[{"name":"react","version":"19.0.0","texts":{}}]`,
		"no version":      `[{"name":"react","texts":{"LICENSE":"MIT"}}]`,
	} {
		dir := t.TempDir()
		if body != "" {
			file := filepath.Join(dir, consoleNotices)
			if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if packages, err := consolePackages(dir); err == nil {
			t.Errorf("%s: accepted as %d packages", name, len(packages))
		}
	}
}

// A package of clients/ is under the Mozilla Public License alone: its LICENSE
// is that text and nothing of the core's terms, and the check refuses the core's.
func TestClientPackageCarriesOnlyTheClientTerms(t *testing.T) {
	o := options{root: root, client: true, sourceOnly: true, version: "v9.9.9", commit: strings.Repeat("a", 40)}
	a, err := inspect(o)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := write(o, a, dir); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(filepath.Join(dir, licenseName)) // #nosec G304 -- the folder this test wrote (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(text), "Mozilla Public License Version 2.0\n") || strings.Contains(string(text), "Business Source License") {
		t.Fatalf("the client license is not the Mozilla text alone:\n%.300s", text)
	}
	if err := check(o, a, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, noticeName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(o, a, dir); err == nil {
		t.Error("the check accepted the core's NOTICE in a client package")
	}
	core := o
	core.client = false
	if err := check(core, a, dir); err == nil {
		t.Error("the check accepted a client package as a core package")
	}
}

// Copied code is named from what the program holds, with its own terms.
func TestCopiedCodeIsNamedWithItsTerms(t *testing.T) {
	program := filepath.Join(t.TempDir(), "program")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", program, "./testdata/copied") // #nosec G204 -- fixed test build (CWE-78)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	o := options{root: root, binaries: []string{program}}
	var err error
	if o.modcache, err = goEnv("GOMODCACHE"); err != nil {
		t.Fatal(err)
	}
	if o.goroot, err = goEnv("GOROOT"); err != nil {
		t.Fatal(err)
	}
	a, err := inspect(o)
	if err != nil {
		t.Fatal(err)
	}
	found := string(thirdParty(o, a))
	for _, want := range []string{"copied from go-spiffe", "Apache License", "github.com/crewjam/saml", "Ross Kinder"} {
		if !strings.Contains(found, want) {
			t.Errorf("the notices of a program that holds copied code do not name %q", want)
		}
	}
}

// The example connector module is a TinyGo program: its runtime is named, and a
// module of an unknown compiler is refused.
func TestWebAssemblyModuleNamesItsRuntime(t *testing.T) {
	o := options{root: root, binaries: []string{filepath.Join(root, "examples/connector-module/example-appliance.wasm")}}
	a, err := inspect(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.others) != 1 || a.others[0].name != "TinyGo runtime and standard library" {
		t.Fatalf("the example module named %v", a.others)
	}
	unknown := filepath.Join(t.TempDir(), "m.wasm")
	if err := os.WriteFile(unknown, []byte("\x00asm\x01\x00\x00\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.binaries = []string{unknown}
	if _, err := inspect(o); err == nil {
		t.Error("a module of an unknown compiler was accepted")
	}
}

// The programs' build records cannot see into the connector module that they
// embed, so it may link nothing that they do not link themselves.
func TestEmbeddedConnectorModuleAddsNoModule(t *testing.T) {
	modules := func(goos, goarch, pkg string) map[string]bool {
		list := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}@{{.Version}}{{end}}", pkg) // #nosec G204 -- fixed test command (CWE-78)
		list.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := list.Output()
		if err != nil {
			t.Fatalf("list %s: %v", pkg, err)
		}
		found := map[string]bool{}
		for _, m := range strings.Fields(string(out)) {
			found[m] = true
		}
		return found
	}
	inside := modules("wasip1", "wasm", "trstctl.com/trstctl/internal/connector/wasm/module")
	for _, program := range []string{"trstctl.com/trstctl/cmd/trstctl", "trstctl.com/trstctl/cmd/trstctl-agent"} {
		outside := modules("linux", "amd64", program)
		for m := range inside {
			if !outside[m] {
				t.Errorf("%s embeds the connector module, which links %s: its notices would not name it", program, m)
			}
		}
	}
}
