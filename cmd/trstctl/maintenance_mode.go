// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"

	"trstctl.com/trstctl/internal/config"
)

// Check the selected command before backup creates an output or tightens
// permissions, or restore inspects the deployment's recovery material.
// The server still validates the actual connections and recovery inputs.
func checkMaintenanceMode(cfg *config.Config, command string) error {
	if cfg.Postgres.Mode == config.PostgresBundled {
		if command == "--upgrade-preflight" {
			return fmt.Errorf("%s requires external PostgreSQL. This evaluation uses bundled PostgreSQL. Use --check-config to check the installation mode before planning an upgrade", command)
		}
		return fmt.Errorf("%s requires external PostgreSQL and external NATS. This evaluation uses bundled PostgreSQL. Changing connection settings alone will not transfer existing data", command)
	}
	if command != "--upgrade-preflight" && cfg.NATS.Mode == config.NATSEmbedded {
		return fmt.Errorf("%s requires external NATS and external PostgreSQL. This installation uses embedded NATS. Use --check-config to confirm the storage modes", command)
	}
	return nil
}
