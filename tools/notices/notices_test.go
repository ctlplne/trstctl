// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"os"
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
