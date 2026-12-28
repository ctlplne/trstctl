// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestChangedLinesOfARuleKeepTheirPlace(t *testing.T) {
	inForce := "allow if {\n\tinput.action == \"revoke\"\n}\n\nallow if {\n\tinput.action == \"issue\"\n\tinput.profile == \"web\"\n}\n"
	for name, tc := range map[string]struct {
		next string
		want []string
	}{
		"nothing":     {inForce, nil},
		"indentation": {strings.ReplaceAll(inForce, "\t", "    ") + "\n\n", nil},
		"a condition moves to the other body": {
			"allow if {\n\tinput.action == \"revoke\"\n\tinput.profile == \"web\"\n}\n\nallow if {\n\tinput.action == \"issue\"\n}\n",
			[]string{`adds: input.profile == "web" (after: input.action == "revoke")`, `removes: input.profile == "web" (after: input.action == "issue")`},
		},
		"one line changes": {
			strings.Replace(inForce, `"web"`, `"bank"`, 1),
			[]string{`removes: input.profile == "web" (after: input.action == "issue")`, `adds: input.profile == "bank" (after: input.action == "issue")`},
		},
		"two lines at the start": {
			"package a\nimport b\n" + inForce, []string{"adds: package a (at the start)", "adds: import b"},
		},
		"everything goes": {"", []string{
			"removes: allow if { (at the start)", `removes: input.action == "revoke"`, "removes: }",
			"removes: allow if {", `removes: input.action == "issue"`, `removes: input.profile == "web"`, "removes: }",
		}},
	} {
		if got, compared := changedLines(inForce, tc.next); !compared || !slices.Equal(got, tc.want) {
			t.Errorf("%s: compared %v, got\n%s\nwant\n%s", name, compared, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}

	// Two versions that differ from the first line to the last over more lines than are compared.
	var one, two strings.Builder
	for i := range ruleLinesCompared + 1 {
		fmt.Fprintf(&one, "a%d\n", i)
		fmt.Fprintf(&two, "b%d\n", i)
	}
	if got, compared := changedLines(one.String(), two.String()); compared || got != nil {
		t.Errorf("compared %d lines of two versions that are longer than the bound", len(got))
	}
	// A long rule in which one line changes is compared.
	if got, compared := changedLines(one.String(), strings.Replace(one.String(), "a900\n", "a900x\n", 1)); !compared || len(got) != 2 {
		t.Errorf("one changed line in a long rule: compared %v, %q", compared, got)
	}
}
