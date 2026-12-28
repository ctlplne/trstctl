// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"

	"trstctl.com/trstctl/internal/api"
)

func (s *Server) regionPeers(ctx context.Context) []api.SystemRegionPeer {
	reporter, ok := s.federation.(FederationStatusReporter)
	if !ok {
		return nil
	}
	return reporter.PeerStatus(ctx)
}

// markRegionOfOthers marks a copy from the other region that is behind only
// because organizations are held back: for a reader whose own organization is not
// one of them, the copy keeps up.
func markRegionOfOthers(dependencies []api.SystemDependency, peers []api.SystemRegionPeer) {
	held := false
	for _, peer := range peers {
		if !peer.Reachable || peer.Problem != "" || peer.BehindRecords > 0 {
			return
		}
		held = held || len(peer.Held) > 0
	}
	for i := range dependencies {
		if dependencies[i].Name == "federation_import" && !dependencies[i].Ready {
			dependencies[i].OthersOnly = held
		}
	}
}
