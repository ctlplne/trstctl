// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"strings"
	"testing"
)

func TestImportedCutoverApprovalKeepsTheStrictestDuplicate(t *testing.T) {
	fp := fingerprintOf(1)
	for _, pair := range [][]string{{"no", "yes"}, {"yes", "no"}, {"", "1"}, {"true", ""}} {
		data := "fingerprint_sha256,Approval\n" + fp + "," + pair[0] + "\n" + fp + "," + pair[1] + "\n"
		rows, err := Parse([]byte(data), map[string]string{"Approval": "cutover_approval_required"})
		if err != nil {
			t.Fatal(err)
		}
		got := Map(rows, nil, now).Items
		if len(got) != 2 || got[1].Outcome != OutcomeDuplicate || got[1].DuplicateOf != got[0].Row || got[0].CutoverApprovalRequired == nil || !*got[0].CutoverApprovalRequired {
			t.Fatalf("approval was lost on the canonical row for %q", pair)
		}
	}
}

func TestImportedCutoverApprovalDistinguishesUnknownAndExplicitRules(t *testing.T) {
	data := "fingerprint_sha256,cutover_approval_required\n" + fingerprintOf(1) + ",false\n" + fingerprintOf(2) + ",\n" + fingerprintOf(3) + ",manual exception\n"
	rows, err := Parse([]byte(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := Map(rows, nil, now).Items
	if got[0].CutoverApprovalRequired == nil || *got[0].CutoverApprovalRequired || got[1].CutoverApprovalRequired != nil || got[2].Outcome != OutcomeUnparseable || !strings.Contains(got[2].Reason, "cutover_approval_required") {
		t.Fatal("optional, unspecified and unrecognized rules must be distinct in the preview")
	}
}
