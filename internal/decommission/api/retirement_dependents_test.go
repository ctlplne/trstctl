// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// A retirement refused for its dependents names them, and says nothing was recorded.
func TestRetirementDependentsRefusalNamesTheDependents(t *testing.T) {
	got := retirementDependentsRefusal([]string{"certificate 0a", "certificate 0b"})
	for _, want := range []string{"2 dependents", "certificate 0a", "certificate 0b", "Nothing was recorded"} {
		if !strings.Contains(got, want) {
			t.Errorf("refusal %q lacks %q", got, want)
		}
	}
	many := make([]string, 13)
	for i := range many {
		many[i] = "certificate x"
	}
	if got := retirementDependentsRefusal(many); !strings.Contains(got, "and 3 more") {
		t.Errorf("a long list is not cut: %q", got)
	}
}
