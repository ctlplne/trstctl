// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
)

// What a reader is shown is no part of what is approved: a release without the field computes the
// same digest.
func TestApprovalFactsAreNotPartOfTheDigest(t *testing.T) {
	request := projections.ApprovalRequested{ID: "r", ResourceKind: "secret_promotion", ResourceID: "p/prod", Action: "promote",
		Requester: "alice", EvidenceRefs: []string{"plan_digest:d"}}
	without, err := operationApprovalIntentDigest("tenant", request)
	if err != nil {
		t.Fatal(err)
	}
	request.Facts = []string{"asks:secret 1: create prod/db/password"}
	with, err := operationApprovalIntentDigest("tenant", request)
	if err != nil {
		t.Fatal(err)
	}
	if with != without {
		t.Fatalf("the facts change the digest: %s != %s", with, without)
	}
}

func TestApprovalFactsAreBounded(t *testing.T) {
	var many []string
	for i := range 500 {
		many = append(many, fmt.Sprintf("asks:member %d: name", i))
	}
	got := boundedApprovalFacts(many)
	if len(got) != maxApprovalFactLines || got[len(got)-1] != "asks:more: 301 more lines are not shown" {
		t.Fatalf("%d lines, last %q", len(got), got[len(got)-1])
	}
	long := strings.Repeat("x", 10_000)
	got = boundedApprovalFacts([]string{long, long, long, long, long, long, long, long})
	if factBytes(got) > maxApprovalFactBytes || !strings.Contains(got[len(got)-1], "2 more lines") {
		t.Fatalf("%d bytes, %d lines, last %q", factBytes(got), len(got), got[len(got)-1])
	}
	if same := boundedApprovalFacts(many[:200]); len(same) != 200 {
		t.Fatalf("a list that fits was cut to %d", len(same))
	}
}
