// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A ceremony that created its authority keeps saying that its quorum was met;
// a cancelled one never does.
func TestCeremonyResponseReportsQuorumAfterCompletion(t *testing.T) {
	for _, tc := range []struct {
		status    string
		approvals int
		want      bool
	}{
		{"pending", 1, false},
		{"pending", 2, true},
		{"completed", 2, true},
		{"cancelled", 2, false},
	} {
		got := ceremonyResponse(store.KeyCeremony{Status: tc.status, Approvals: tc.approvals, Threshold: 2}).QuorumMet
		if got != tc.want {
			t.Errorf("%s ceremony with %d of 2 approvals: quorum_met = %v, want %v", tc.status, tc.approvals, got, tc.want)
		}
	}
}
