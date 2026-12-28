// SPDX-License-Identifier: BUSL-1.1

package store

import "context"

// CountOutboxWaitingFor counts, over every tenant, the accepted deliveries that
// wait with this recorded class. Only the number leaves the store.
func (s *Store) CountOutboxWaitingFor(ctx context.Context, class string) (int, error) {
	var count int
	//trstctl:system-query — cross-tenant by design: the Provider's status page counts its own waiting deliveries; no tenant, destination or payload is returned.
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE tenant_id IS NOT NULL AND status = 'pending' AND last_error = $1`, class).Scan(&count)
	return count, err
}
