// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// PoolTargetsTx reads the two reviewed hosts in stable lock order, including
// their current revisions. Called under the source identity lock on writes.
func (s *Store) PoolTargetsTx(ctx context.Context, tx pgx.Tx, tenantID, sourceID, destinationID string, lock bool) (map[string]DeploymentTarget, error) {
	q := `SELECT id::text,type,config,revision_id,enabled FROM deployment_targets
 WHERE tenant_id=$1 AND id IN ($2,$3) ORDER BY id`
	if lock {
		q += " FOR UPDATE"
	}
	rows, err := tx.Query(ctx, q, tenantID, sourceID, destinationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	targets := make(map[string]DeploymentTarget, 2)
	for rows.Next() {
		var d DeploymentTarget
		if err := rows.Scan(&d.ID, &d.Type, &d.Config, &d.RevisionID, &d.Enabled); err != nil {
			return nil, err
		}
		targets[d.ID] = d
	}
	return targets, rows.Err()
}

// PoolAgentOccupiedTx also counts requests awaiting approval. A different
// destination name on the same agent must not reserve a second key for it.
func (s *Store) PoolAgentOccupiedTx(ctx context.Context, tx pgx.Tx, tenantID, sourceID, memberID, agentID string) (bool, error) {
	var found bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identities i
 JOIN deployment_targets t ON t.tenant_id=i.tenant_id AND t.id::text=i.attributes->>'deployment_target_id'
 WHERE i.tenant_id=$1 AND i.attributes->>'endpoint_pool_identity_id'=$2 AND i.id::text<>$3
 AND i.status NOT IN ('retired','revoked','handed_over') AND t.config->>'required_agent_id'=$4)`, tenantID, sourceID, memberID, agentID).Scan(&found)
	return found, err
}
