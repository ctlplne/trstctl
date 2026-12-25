// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"fmt"
)

// AgentHeartbeatHostRootsSchemaVersion adds the folders that a host agent's execution profile lets it write in
// to the executor census. It is introduced by that list; every earlier report stays independently optional.
const AgentHeartbeatHostRootsSchemaVersion = 9

// AgentHostRootsMax and AgentHostRootMaxBytes bound the host folders an agent reports.
const (
	AgentHostRootsMax     = 32
	AgentHostRootMaxBytes = 256
)

// validateAgentHeartbeatHostRoots binds the folder list to the schema version that introduced it and
// holds it to its bounds.
func validateAgentHeartbeatHostRoots(schemaVersion int, heartbeat AgentHeartbeat) error {
	var roots []string
	if heartbeat.Executors != nil {
		roots = heartbeat.Executors.HostRoots
	}
	if len(roots) == 0 {
		return nil
	}
	if schemaVersion != AgentHeartbeatHostRootsSchemaVersion {
		return fmt.Errorf("projections: agent.heartbeat v%d cannot carry host folders", schemaVersion)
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
