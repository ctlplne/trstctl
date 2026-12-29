// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The console, the command line and an assistant learn from runtimeAvailability
// that an operation needs a license, before anybody calls it, and the proof that
// a build without ee/ offers nothing paid (scripts/ci/paid-locks-removed.py) takes
// its list from there.
func TestEveryLicenseRefusalIsKnownBeforeTheCall(t *testing.T) {
	// The support status is itself the answer: it says what a contract would add.
	answersItself := map[string]bool{"EnterpriseSupportUnlicensed": true}
	declared := regexp.MustCompile(`(?m)^const (\w+Unlicensed) = `)
	source, err := os.ReadFile("runtime_availability.go")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		text, err := os.ReadFile(name) // #nosec G304 -- the package's own source (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range declared.FindAllStringSubmatch(string(text), -1) {
			found++
			if !answersItself[match[1]] && !strings.Contains(string(source), match[1]) {
				t.Errorf("runtimeAvailability does not name the operations that answer with %s (%s)", match[1], name)
			}
		}
	}
	if found < 5 {
		t.Fatalf("found %d refusals; does this guard still read the right declarations?", found)
	}
}
