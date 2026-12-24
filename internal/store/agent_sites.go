// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// AgentSites is what a host agent serves: the sites whose destination names it, and when the
// first of their certificates ends.
type AgentSites struct {
	Count     int
	FirstEnds *time.Time
}

// AgentServedSites counts, keyed by agent ID, the sites that each host agent serves. A site
// that is revoked or retired is not counted, so the count matches the list of ListIdentitiesPageForAgent.
func (s *Store) AgentServedSites(ctx context.Context, tenantID string) (map[string]AgentSites, error) {
	out := map[string]AgentSites{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id::text, count(*)::int, min(i.not_after)
			  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			  JOIN agents a ON a.tenant_id = i.tenant_id AND a.id::text = t.config->>'required_agent_id'
			 WHERE i.tenant_id = $1 AND i.status IN `+servedByAgentStatuses+`
			 GROUP BY a.id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var sites AgentSites
			if err := rows.Scan(&id, &sites.Count, &sites.FirstEnds); err != nil {
				return err
			}
			out[id] = sites
		}
		return rows.Err()
	})
	return out, err
}
