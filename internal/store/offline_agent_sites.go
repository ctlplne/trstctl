// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// OfflineAgent is a host agent that has not been seen for a while and that renews the
// certificates of some sites, which run towards their end without it.
type OfflineAgent struct {
	AgentID  string
	Name     string
	LastSeen time.Time
	Sites    int
	// FirstSite is the site whose certificate ends first, and FirstEnds when.
	FirstSite string
	FirstEnds time.Time
	// ShortestLead is the earliest a site of this agent is renewed before its end: the last
	// third of the shortest certificate it serves.
	ShortestLead time.Duration
}

const offlineAgentSitesSQL = `
	SELECT a.id::text, a.name, a.last_seen_at, count(*),
	       (array_agg(i.name ORDER BY c.not_after))[1], min(c.not_after),
	       extract(epoch FROM min((c.not_after - c.not_before) / 3))
	  FROM agents a
	  JOIN deployment_targets dt ON dt.tenant_id = a.tenant_id AND dt.enabled
	   AND dt.config->>'required_agent_id' = a.id::text
	  JOIN identities i ON i.tenant_id = a.tenant_id AND i.kind = 'x509_certificate'
	   AND i.status IN ('deployed', 'renewing', 'renewal_failed')
	   AND i.attributes->>'deployment_target_id' = dt.id::text
	  JOIN certificates c ON c.tenant_id = a.tenant_id AND c.fingerprint = ` + lastServedFingerprintSQL + `
	 WHERE a.tenant_id = $1 AND a.offboarded_at IS NULL AND a.last_seen_at IS NOT NULL AND a.last_seen_at < $2
	   AND c.not_after IS NOT NULL AND c.not_before IS NOT NULL AND ` + notHandedOverSQL + `
	 GROUP BY a.id, a.name, a.last_seen_at
	 ORDER BY min(c.not_after), a.id`

// TenantsWithOfflineAgents lists the tenants that have an agent last seen before a time.
func (s *Store) TenantsWithOfflineAgents(ctx context.Context, lastSeenBefore time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants have an agent that went quiet, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT tenant_id::text FROM agents
		  WHERE offboarded_at IS NULL AND last_seen_at IS NOT NULL AND last_seen_at < $1 ORDER BY 1`, lastSeenBefore)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListOfflineAgents returns this tenant's agents last seen before a time that renew the
// certificates of at least one site, the one whose certificate ends first at the top.
func (s *Store) ListOfflineAgents(ctx context.Context, tenantID string, lastSeenBefore time.Time) ([]OfflineAgent, error) {
	var out []OfflineAgent
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, offlineAgentSitesSQL, tenantID, lastSeenBefore)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OfflineAgent, error) {
			var a OfflineAgent
			var lead float64
			err := row.Scan(&a.AgentID, &a.Name, &a.LastSeen, &a.Sites, &a.FirstSite, &a.FirstEnds, &lead)
			a.ShortestLead = time.Duration(lead * float64(time.Second))
			return a, err
		})
		return err
	})
	return out, err
}
