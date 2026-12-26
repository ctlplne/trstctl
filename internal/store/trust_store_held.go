// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// HostTrustStoreHolds reports whether the latest inventory of the host agent's
// trust stores shows the certificate in the operating system's store. Only the
// latest run counts, so a root that was removed since is not taken as present.
// A store of one application (Java, a browser) does not count for the host.
func (s *Store) HostTrustStoreHolds(ctx context.Context, tenantID, agentID, fingerprint string) (bool, error) {
	var held bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM discovery_findings
			 WHERE tenant_id = $1 AND kind = 'trust-store' AND lower(fingerprint) = $3
			   AND metadata->>'agent_id' = $2 AND metadata->>'trust_store_kind' IN ('os', 'windows')
			   AND run_id = (SELECT run_id FROM discovery_findings
			                  WHERE tenant_id = $1 AND kind = 'trust-store' AND metadata->>'agent_id' = $2
			                  ORDER BY discovered_at DESC LIMIT 1))`, tenantID, agentID, fingerprint).Scan(&held)
	})
	return held, err
}
