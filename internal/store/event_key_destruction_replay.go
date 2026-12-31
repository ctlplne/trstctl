// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventprotect"
)

// PendingEventKeyDestructionAfter reports whether the tenant's inline offboard
// has already erased an event preceding its retained offboard source. The
// pending effect is a commit witness, not permission to erase any new residue.
// Every candidate must match the exact shape written by the offboard command.
func (s *Store) PendingEventKeyDestructionAfter(ctx context.Context, tenantID string, sequence uint64) (bool, error) {
	if sequence == 0 || sequence > math.MaxInt64 {
		return false, fmt.Errorf("store: invalid event key destruction replay sequence")
	}
	offboard, err := s.PendingEventKeyDestructionSequence(ctx, tenantID)
	return offboard > sequence, err
}

// PendingEventKeyDestructionSequence is the source sequence of the latest offboard
// whose inline erasure of this tenant is pending its key destruction, or zero.
func (s *Store) PendingEventKeyDestructionSequence(ctx context.Context, tenantID string) (uint64, error) {
	var offboard uint64
	// Every replayed event needs a fresh witness. Send its SELECT together
	// with the tenant setup, admission check and commit when the route allows.
	query := `SELECT payload,idempotency_key,destination,
			COALESCE(NULLIF(effect_lane,''),destination),required_agent_role,
			COALESCE(required_agent_id::text,'') FROM outbox
			WHERE tenant_id=$1 AND destination='` + EventKeyDestructionDestination + `'`
	err := s.tenantReads(ctx, tenantID, readStep{TenantRead{sql: query, args: []any{tenantID}}, func(rows pgx.Rows) error {
		for rows.Next() {
			var payload []byte
			var key, destination, lane, role, agent string
			if err := rows.Scan(&payload, &key, &destination, &lane, &role, &agent); err != nil {
				return err
			}
			var request eventprotect.DestructionRequest
			if err := json.Unmarshal(payload, &request); err != nil || request.Validate() != nil {
				return fmt.Errorf("store: invalid pending event key destruction replay witness for tenant %s", tenantID)
			}
			canonical, err := json.Marshal(request)
			if err != nil || !bytes.Equal(payload, canonical) ||
				request.Ref.TenantID != tenantID || key != EventKeyDestructionOutboxKey(request.OperationID) ||
				destination != EventKeyDestructionDestination || lane != destination || role != "control_plane" || agent != "" {
				return fmt.Errorf("store: invalid pending event key destruction replay witness for tenant %s", tenantID)
			}
			offboard = max(offboard, request.OffboardSequence)
		}
		return rows.Err()
	}})
	return offboard, err
}
