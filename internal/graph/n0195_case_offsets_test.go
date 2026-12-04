// SPDX-License-Identifier: BUSL-1.1
package graph

import (
	"strings"
	"testing"
)

// N0195: letters whose upper case is longer in UTF-8 must not shift the
// clause offsets applied to the original query.
func TestN0195ClauseOffsetsSurviveLengthChangingCaseMappings(t *testing.T) {
	q := "MATCH (a) " + strings.Repeat("ɐ", 10) + " RETURN a"
	match, _, ret, err := splitClauses(q)
	if err != nil {
		t.Fatalf("splitClauses: %v", err)
	}
	if strings.TrimSpace(ret) != "a" {
		t.Fatalf("return clause = %q, want a", ret)
	}
	if !strings.Contains(match, "ɐ") {
		t.Fatalf("match clause lost its text: %q", match)
	}
	if got := asciiUpper("match ɐ where"); len(got) != len("match ɐ where") || !strings.HasPrefix(got, "MATCH") {
		t.Fatalf("asciiUpper changed the length or missed ASCII: %q", got)
	}
}
