// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A person's item names each account or host with who approved it and whether it was opened,
// puts emergency access first, and counts what did not fit.
func TestPAMReachItemListsAccountsWithTheirApprovals(t *testing.T) {
	day := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	devon := pamReachPerson{subject: "devon", entries: []pamReachEntry{
		{targetType: "postgres", targetID: "orders-db", role: "reader", state: "opened", approvers: []string{"mira", "noor"}, approvalID: "new", at: day.Add(48 * time.Hour)},
		{targetType: "ssh", targetID: "web|1", role: "user", state: "approved by the person themselves", approvers: []string{"devon"}, approvalID: "solo", at: day},
	}}
	const period = PAMReachPeriodRefPrefix + "2026-09-26/2026-12-25"
	item := pamReachItem(devon, 4, period)
	if item.NHIID != "pam-person:devon" || item.NHIKind != "person_access" || item.Risk != "medium" ||
		item.Entitlement != "2 accounts and hosts with approval: orders-db, web|1" {
		t.Fatalf("item = %+v", item)
	}
	if want := []string{
		period,
		PAMReachRefPrefix + "postgres|orders-db|reader|opened|mira,noor|new|2026-12-03",
		PAMReachRefPrefix + "ssh|web/1|user|approved by the person themselves|devon|solo|2026-12-01",
	}; !slices.Equal(item.EvidenceRefs, want) {
		t.Fatalf("refs = %q, want %q", item.EvidenceRefs, want)
	}
	noor := pamReachPerson{subject: "noor", responder: true}
	for i := range 25 {
		noor.entries = append(noor.entries, pamReachEntry{targetType: "ssh", targetID: "host-" + string(rune('a'+i)), role: "user", state: "opened", approvalID: "a", at: day})
	}
	item = pamReachItem(noor, 30, period)
	if len(item.EvidenceRefs) != 20 || !slices.Contains(item.EvidenceRefs, PAMReachMoreRefPrefix+"8") || !slices.Contains(item.EvidenceRefs, PAMReachEmergencyRefPrefix+"30") {
		t.Fatalf("refs = %q", item.EvidenceRefs)
	}
	if item.Risk != "high" || !strings.HasPrefix(item.Entitlement, "emergency access to all 30 without review; 25 accounts") || !strings.HasSuffix(item.Entitlement, " and 20 more") {
		t.Fatalf("item = %+v", item)
	}
}

// A review holds a limited number of items. People for whom there is no room are named in its
// last item: the review never fails for them and never leaves one out without a word.
func TestPAMReachItemsNameThePeopleWithoutRoom(t *testing.T) {
	var people []pamReachPerson
	for i := range 30 {
		people = append(people, pamReachPerson{subject: "person-" + strconv.Itoa(i), responder: i == 29})
	}
	if items := pamReachItems(people, 5, 30, "p"); len(items) != 30 || items[29].NHIID != "pam-person:person-29" {
		t.Fatalf("with room for all: %d items", len(items))
	}
	items := pamReachItems(people, 5, 4, "p")
	if len(items) != 4 || items[2].NHIID != "pam-person:person-2" {
		t.Fatalf("with room for four: %+v", items)
	}
	rest := items[3]
	if rest.DisplayName != "27 more people" || rest.Risk != "high" || !slices.Contains(rest.EvidenceRefs, PAMReachPersonRefPrefix+"person-3|0") ||
		!slices.Contains(rest.EvidenceRefs, PAMReachMoreRefPrefix+"10") {
		t.Fatalf("the others = %+v", rest)
	}
	if items := pamReachItems(people, 5, 0, "p"); len(items) != 0 {
		t.Fatalf("without room: %+v", items)
	}
}

func TestPAMReachTargetReadsTheApprovedResourceName(t *testing.T) {
	for name, want := range map[string][3]string{
		"postgres/orders-db:reader": {"postgres", "orders-db", "reader"},
		"ssh/host:2222:user":        {"ssh", "host:2222", "user"},
		"postgres/plain":            {"postgres", "plain", ""},
	} {
		kind, id, role := reachTarget(name)
		if [3]string{kind, id, role} != want {
			t.Fatalf("%s = %s %s %s, want %v", name, kind, id, role, want)
		}
	}
}
