// SPDX-License-Identifier: BUSL-1.1

package projections

import "errors"

// AgentHostRootsMax and AgentHostRootMaxBytes bound the host folders an agent reports.
const (
	AgentHostRootsMax     = 32
	AgentHostRootMaxBytes = 256
)

// validateAgentHeartbeatHostRoots holds the folder list of an executor census to its bounds. The list is
// an optional field of every version with a census: the last release reads those versions and skips it.
func validateAgentHeartbeatHostRoots(heartbeat AgentHeartbeat) error {
	var roots []string
	if heartbeat.Executors != nil {
		roots = heartbeat.Executors.HostRoots
	}
	if len(roots) > AgentHostRootsMax {
		return errors.New("projections: agent executor census lists too many host folders")
	}
	for _, root := range roots {
		if root == "" || len(root) > AgentHostRootMaxBytes {
			return errors.New("projections: agent executor census carries an empty or oversized host folder")
		}
	}
	return nil
}
