// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// A check of the commercial code skips in a copy without ee/. In the lanes of
// the whole repository it must not be able to, so every workflow that runs Go
// tests says so for all of its jobs.
func TestEveryWorkflowThatTestsRequiresThePaidCode(t *testing.T) {
	workflows, err := filepath.Glob("../.github/workflows/*.yml")
	if err != nil {
		t.Fatal(err)
	}
	tests := regexp.MustCompile(`(?m)^[^#\n]*(\bgo test\b|\bmake (test|ee-test|e2e|fuzz)[a-z-]*)`)
	required := "\nenv:\n"
	setting := "\n  " + repotree.RequirePaidCodeEnv + `: "1"` + "\n"
	checked := 0
	for _, path := range workflows {
		body := read(t, path)
		if !tests.MatchString(body) {
			continue
		}
		checked++
		_, environment, found := strings.Cut(body, required)
		environment, _, _ = strings.Cut("\n"+environment, "\njobs:")
		if !found || !strings.Contains(environment, setting) {
			t.Errorf("%s runs Go tests without %s=1 for the whole workflow", filepath.Base(path), repotree.RequirePaidCodeEnv)
		}
	}
	if checked < 3 {
		t.Fatalf("found %d workflows that run Go tests; the search is wrong", checked)
	}
}
