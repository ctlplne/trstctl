// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// RecordedIssuance names a delivered certificate request that still carries an
// unanswered attempt although its certificate is on record.
type RecordedIssuance struct {
	TenantID string
	RowID    int64
}

// UncertainRecordedIssuances lists such rows, the oldest first. A first issuance
// handed to a host agent is recorded as the agent's job.
func (s *Store) UncertainRecordedIssuances(ctx context.Context, limit int) ([]RecordedIssuance, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader asks which certificate requests are settled, then settles each under tenant-scoped RLS; certificates and jobs are joined on the row's own tenant_id.
		`SELECT o.tenant_id::text, o.id FROM outbox o
		  WHERE o.destination IN ('ca.issue','ca.renew') AND o.status = 'delivered' AND cardinality(o.receiver_pending_ids) > 0
		    AND (EXISTS (SELECT 1 FROM certificates c WHERE c.tenant_id = o.tenant_id
		           AND c.issuance_idempotency_key IN ('issue:' || o.idempotency_key, 'renew:' || o.idempotency_key))
		      OR EXISTS (SELECT 1 FROM outbox h WHERE h.tenant_id = o.tenant_id AND h.destination = 'endpoint.renew'
		           AND h.idempotency_key = 'host-issue:issue:' || o.idempotency_key))
		  ORDER BY o.id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[RecordedIssuance])
}
