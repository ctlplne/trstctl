// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/store"
)

// HeldWork is what a backup holds that a restore keeps for a person. The signed
// manifest carries it, so that a restore told not to carry it can say so before
// it writes. The database rows themselves may be sealed with tenant keys, which
// only a restore that has begun can open.
type HeldWork struct {
	// Deliveries whose outcome was unknown when the backup was taken.
	Deliveries int `json:"deliveries"`
	// SecretSyncs that may have reached their receiver.
	SecretSyncs int `json:"secret_syncs"`
	// Rewraps of a credential key that were still in progress.
	Rewraps int `json:"rewraps"`
}

// Total is zero when the backup holds nothing for a person.
func (h HeldWork) Total() int { return h.Deliveries + h.SecretSyncs + h.Rewraps }

func (h HeldWork) String() string {
	return fmt.Sprintf("%d deliveries with an unknown outcome, %d secret syncs that may have reached their receiver and %d key rewraps in progress",
		h.Deliveries, h.SecretSyncs, h.Rewraps)
}

// CountHeldWork counts, in the backup's own snapshot, what
// store.FinishFullRestoreAt would hold after restoring it.
func CountHeldWork(ctx context.Context, snapshot *PostgresStateSnapshot) (HeldWork, error) {
	var held HeldWork
	tx, err := snapshot.transaction()
	if err != nil {
		return held, err
	}
	//trstctl:system-query — cross-tenant by design: the backup counts, in the snapshot it exports, the rows of every tenant_id that a restore would hold; only the three counts leave the query.
	err = tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM outbox q WHERE cardinality(q.receiver_pending_ids) > 0 OR NOT `+store.AgentAttemptsResolvedSQL("q")+`),
		(SELECT count(*) FROM outbox WHERE secret_sync_receiver_effect_state = 'effect_possible'),
		(SELECT count(*) FROM application_secret_rewrap_gates WHERE rewrap_in_progress)`).
		Scan(&held.Deliveries, &held.SecretSyncs, &held.Rewraps)
	if err != nil {
		return held, fmt.Errorf("backup: count the work that a restore holds: %w", err)
	}
	return held, nil
}
