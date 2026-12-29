// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"testing"

	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// A failed commit leaves the deleted import on the firewall's list of the
// account's changes. The next renewal, with another certificate, is not stopped
// by it.
func TestInspectionRenewsAgainAfterAFailedCommit(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	first := s.next()
	s.fw.FailCommitJobs(1)
	s.want(first.request(orderedrollout.PhaseAdd), orderedrollout.UnitFailed)
	second := s.next()
	s.want(second.request(orderedrollout.PhaseCheck), orderedrollout.UnitDone)
	s.want(second.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
}
