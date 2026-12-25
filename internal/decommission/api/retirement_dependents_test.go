// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// The answer to a retirement says at once that the key stays while something depends on it.
func TestRetirementNoticeNamesTheDependents(t *testing.T) {
	if count, names, text := retirementNotice(nil); count != 0 || names != nil || text != "" {
		t.Fatalf("a key without dependents got %d, %v, %q", count, names, text)
	}
	many := make([]string, 13)
	for i := range many {
		many[i] = "certificate x"
	}
	count, names, text := retirementNotice(many)
	if count != 13 || len(names) != retirementNoticeNames || !strings.Contains(text, "will not be destroyed: 13 dependents") {
		t.Fatalf("notice = %d, %v, %q", count, names, text)
	}
}
