// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ErrOrderedRolloutOnly refuses work that would change one destination of a
// certificate that has an ordered rollout.
var ErrOrderedRolloutOnly = errors.New("this certificate is installed only through its ordered rollout: start a run there, or end the rollout first")

// refuseBesideOrderedRollout is the one place that no way of installing a
// certificate passes by: renewal elsewhere, a move to another CA, a deployment or
// a restore by hand. The rollout's own renewal job carries its rollout block; an
// entry with a reserved ID replays work that was accepted before.
func refuseBesideOrderedRollout(ctx context.Context, tx pgx.Tx, e Entry) error {
	switch e.Destination {
	case "endpoint.renew", "connector.deploy", DestinationConnectorRollback:
	default:
		return nil
	}
	var route struct {
		IdentityID string          `json:"identity_id"`
		Rollout    json.RawMessage `json:"rollout"`
	}
	if e.ReservedID != 0 || json.Unmarshal(e.Payload, &route) != nil || route.IdentityID == "" || len(route.Rollout) != 0 {
		return nil
	}
	var ordered bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ordered_rollouts
		WHERE tenant_id = $1 AND identity_id::text = $2 AND status = 'active')`, e.TenantID, route.IdentityID).Scan(&ordered); err != nil {
		return fmt.Errorf("orchestrator: look for an ordered rollout: %w", err)
	}
	if ordered {
		return ErrOrderedRolloutOnly
	}
	return nil
}
