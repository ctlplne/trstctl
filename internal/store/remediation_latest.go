// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// LatestRemediationRun carries only the evidence needed to connect an
// inventory item to its latest playbook run. It does not imply delivery.
type LatestRemediationRun struct {
	ID                  string
	InventoryID         string
	PlaybookID          string
	Rule                string
	Status              string
	Phase               string
	CreatedAt           time.Time
	ConnectorDeliveryID *string
}

// LatestInventoryRemediations selects the newest run for each requested
// inventory item. The owner queue includes manual and automatic actions.
// An automation actor selects only that actor's runs, one per policy rule.
// UUIDs break timestamp ties; they do not tell us which request came first.
func (s *Store) LatestInventoryRemediations(ctx context.Context, tenantID string, inventoryIDs, playbooks []string, automationActor string) ([]LatestRemediationRun, error) {
	if len(inventoryIDs) == 0 || len(playbooks) == 0 {
		return nil, nil
	}
	var out []LatestRemediationRun
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
 WITH candidates AS (
     SELECT id, inventory_id, playbook_id, status, phase, created_at, connector_delivery_id,
            CASE WHEN $4::text = '' THEN '' ELSE COALESCE((
              SELECT substr(ref, length('nhi_posture_rule:') + 1)
                FROM unnest(evidence_refs) WITH ORDINALITY AS evidence(ref, position_in_run)
               WHERE starts_with(ref, 'nhi_posture_rule:')
               ORDER BY position_in_run DESC LIMIT 1
            ), '') END AS posture_rule
       FROM remediation_playbook_runs
      WHERE tenant_id = $1 AND inventory_id = ANY($2::text[]) AND inventory_id <> ''
        AND playbook_id = ANY($3::text[]) AND ($4::text = '' OR created_by = $4)
 )
 SELECT DISTINCT ON (inventory_id, posture_rule)
        id::text, inventory_id, playbook_id, posture_rule, status, phase, created_at, connector_delivery_id::text
   FROM candidates
  ORDER BY inventory_id, posture_rule, created_at DESC, id DESC`, tenantID, inventoryIDs, playbooks, automationActor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r LatestRemediationRun
			if err := rows.Scan(&r.ID, &r.InventoryID, &r.PlaybookID, &r.Rule, &r.Status, &r.Phase, &r.CreatedAt, &r.ConnectorDeliveryID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
