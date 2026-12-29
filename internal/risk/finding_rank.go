// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"time"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

// noReach reads a credential with no neighbours: a message about one scan ranks findings
// from their own facts, without building the whole graph.
type noReach struct{}

func (noReach) Reach(string) graph.Impact { return graph.Impact{} }

// RankFinding gives a finding the score and the sentence the risk page gives it when nothing
// else in the inventory is known about it, so a message lists findings in the page's order.
// now is passed in, never read, so the same finding ranks the same on a replay. renewing says
// that the certificate it saw is renewed in time by itself.
func RankFinding(finding store.DiscoveryFinding, ownerAssigned, renewing bool, now time.Time) (score float64, reason string) {
	base := scoreDiscoveryFinding(noReach{}, finding, now, ownerAssigned)
	base.Facts.Renewing = renewing
	row := newRankedRow(base, graph.Impact{}, now)
	if certificateFinding(finding) {
		row.addPlace(finding, now)
	}
	return row.priority.ContextualScore, row.priority.Reason
}
