// SPDX-License-Identifier: BUSL-1.1

// Package repotree tells a test which parts of the source tree this copy has.
// Somebody who builds the Core deletes ee/ and runs the tests, so a check that
// reads the commercial code has to say so instead of failing on a missing file.
package repotree

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// RequirePaidCodeEnv is set to 1 in every CI lane of the whole repository, so
// that a lane which lost ee/ fails and cannot skip its checks in silence.
const RequirePaidCodeEnv = "TRSTCTL_REQUIRE_PAID_CODE"

// NoPaidCode is why a check of the commercial code skips. The Core proof
// (scripts/ci/core-from-source.py) knows the sentence.
const NoPaidCode = "this check reads the commercial code, which this copy of the source does not have"

// TB is the part of testing.TB that this package uses.
type TB interface {
	Helper()
	Skip(args ...any)
	Fatalf(format string, args ...any)
}

// HasPaidCode reports whether this copy has ee/. Use it to leave out the paid
// part of a check that also covers the Core.
func HasPaidCode(t TB) bool {
	t.Helper()
	root, err := moduleRoot()
	if err != nil {
		t.Fatalf("find the source tree: %v", err)
		return false
	}
	info, err := os.Stat(filepath.Join(root, "ee"))
	if err == nil && info.IsDir() {
		return true
	}
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("look for ee/: %v", err)
	}
	if os.Getenv(RequirePaidCodeEnv) == "1" {
		t.Fatalf("%s=1, but this copy of the source has no ee/", RequirePaidCodeEnv)
	}
	return false
}

// NeedPaidCode skips a check that says nothing without ee/.
func NeedPaidCode(t TB) {
	t.Helper()
	if !HasPaidCode(t) {
		t.Skip(NoPaidCode)
	}
}

// Trees returns the folders to walk, without those under ee/ when this copy has
// none. A folder is named from wherever the test runs, such as "ee" or "../ee".
func Trees(t TB, folders ...string) []string {
	t.Helper()
	if HasPaidCode(t) {
		return folders
	}
	return slices.DeleteFunc(slices.Clone(folders), isPaid)
}

// DropPaid removes the entries for files under ee/ from a reviewed list when
// this copy has none, so that the rest of the list is still checked both ways.
func DropPaid[V any](t TB, reviewed map[string]V) map[string]V {
	t.Helper()
	if !HasPaidCode(t) {
		for name := range reviewed {
			if isPaid(name) {
				delete(reviewed, name)
			}
		}
	}
	return reviewed
}

// isPaid reports whether a path from the source tree points into ee/.
func isPaid(name string) bool {
	name = filepath.ToSlash(filepath.Clean(name))
	for strings.HasPrefix(name, "../") {
		name = strings.TrimPrefix(name, "../")
	}
	return name == "ee" || strings.HasPrefix(name, "ee/")
}

// moduleRoot walks up from the test's folder. Tests are built with -trimpath,
// so their own source path does not say where they are.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		mod, err := os.ReadFile(filepath.Join(dir, "go.mod")) // #nosec G304 -- go.mod above the test's own folder (CWE-22)
		if err == nil && bytes.Contains(mod, []byte("module trstctl.com/trstctl\n")) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}
