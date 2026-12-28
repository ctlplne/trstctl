// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

var updateKnownEnvNames = flag.Bool("update-known-env-names", false, "rewrite known_env_names.txt from the repository")

// repositoryEnvNames reads every TRSTCTL_ variable that a program, a deployment file, a script or
// a documentation page of this repository names. Prefixes of a group of names are left out.
func repositoryEnvNames(t *testing.T) []string {
	t.Helper()
	name := regexp.MustCompile(`TRSTCTL_[A-Z0-9_]+`)
	found := map[string]bool{}
	for _, root := range []string{"cmd", "internal", "ee", "deploy", "scripts", "docs", "clients", "Makefile"} {
		path := filepath.Join("..", "..", root)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		err := filepath.WalkDir(path, func(file string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case entry.IsDir():
				if base := entry.Name(); base == "node_modules" || base == "dist" || base == "testdata" || base == ".git" {
					return fs.SkipDir
				}
				return nil
			case strings.HasSuffix(file, "_test.go"), strings.HasSuffix(file, ".gen.go"):
				return nil
			case entry.Name() == "known_env_names.txt":
				return nil // the list must not keep a name alive that nothing else holds any more
			}
			body, err := os.ReadFile(file) // #nosec G304 G122 -- a file of this repository (CWE-22)
			if err != nil || len(body) > 4<<20 || bytes.IndexByte(body, 0) >= 0 {
				return err
			}
			for _, match := range name.FindAllString(string(body), -1) {
				if !strings.HasSuffix(match, "_") {
					found[match] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// A variable that a trstctl program reads is known, so the start does not call it a mistake.
// Adding a variable to a program, a chart or a script changes this list: regenerate it with
// go test ./internal/config -run TestKnownEnvNamesAreCurrent -update-known-env-names.
func TestKnownEnvNamesAreCurrent(t *testing.T) {
	want := strings.Join(repositoryEnvNames(t), "\n") + "\n"
	if strings.Count(want, "\n") < 500 {
		t.Fatalf("the scan found only %d names; its paths are wrong", strings.Count(want, "\n"))
	}
	if !repotree.HasPaidCode(t) {
		// Names that only ee/ reads stay in the list, so without ee/ the check
		// is one way: nothing that this copy names is missing from it.
		if *updateKnownEnvNames {
			t.Fatal("regenerate known_env_names.txt in a copy that has ee/")
		}
		listed := map[string]bool{}
		for _, name := range strings.Fields(knownEnvNamesFile) {
			listed[name] = true
		}
		for _, name := range strings.Fields(want) {
			if !listed[name] {
				t.Errorf("known_env_names.txt does not have %s", name)
			}
		}
		return
	}
	if *updateKnownEnvNames {
		if err := os.WriteFile("known_env_names.txt", []byte(want), 0o644); err != nil { // #nosec G306 -- a tracked source file, not a secret (CWE-732)
			t.Fatal(err)
		}
		return
	}
	if knownEnvNamesFile != want {
		t.Fatal("known_env_names.txt is out of date; run: go test ./internal/config -run TestKnownEnvNamesAreCurrent -update-known-env-names")
	}
}
