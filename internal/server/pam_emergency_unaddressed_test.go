// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/notify"
)

// A notice that reaches only the shared channel says which approvers have no
// address, so nobody assumes they were told by name.
func TestEmergencyNoticeNamesApproversWithoutAnAddress(t *testing.T) {
	entry, err := emergencyNotice("tenant", "session", "devon", "postgres", "orders-db", "reader", "outage", []string{"mira.admin"})
	if err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(entry.Payload, &alert); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 approver has no mail address on record", "only one that reached them: mira.admin"} {
		if !strings.Contains(alert.Detail, want) {
			t.Fatalf("detail %q lacks %q", alert.Detail, want)
		}
	}
	plain, err := emergencyNotice("tenant", "session", "devon", "postgres", "orders-db", "reader", "outage", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain.Payload), "mail address") {
		t.Fatalf("a notice with nobody missing mentions addresses: %s", plain.Payload)
	}
	if got := unaddressedSentence([]string{"a", "b"}); !strings.Contains(got, "2 approvers have no mail address") {
		t.Fatalf("sentence = %q", got)
	}
}
