// SPDX-License-Identifier: BUSL-1.1

package store_test

import "testing"

// 0672 remembers who saved a rotation schedule. A schedule from before it names nobody until the
// control plane has read the event that saved it.
func TestMigration0672KeepsSchedulesAndNamesNobody(t *testing.T) {
	addedColumnKeepsRows(t, 672, "secret_rotation_schedules", "defined_by_ref", "",
		`INSERT INTO secret_rotation_schedules (id, tenant_id, name, provider, secret_key, old_ref, interval_seconds, next_run_at, created_at, updated_at)
		 VALUES ('66720000-0000-4000-8000-0000000000a1', $1, 'orders-db weekly', 'postgresql', 'orders/db', 'orders_app_a', 604800,
		   '2026-12-30T00:00:00Z', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`)
}
