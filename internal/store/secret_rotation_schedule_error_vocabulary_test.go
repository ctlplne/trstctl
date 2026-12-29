// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/schedulerhistory"
	"trstctl.com/trstctl/internal/store"
)

// A text that a run may end with and the read model refuses can never be recorded: the
// schedule stays due, and it holds up every later schedule of its tenant.
func TestTheReadModelTakesEveryTextARotationRunMayEndWith(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	at := time.Date(2026, 8, 11, 11, 0, 0, 0, time.UTC)
	const scheduleID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeee155"
	seedSecretRotationSchedule(t, s, store.SecretRotationSchedule{
		ID: scheduleID, TenantID: tenantA, Name: "texts", Provider: "connector:ci",
		Key: "service/password", OldRef: "version:1", IntervalSeconds: 60,
		Enabled: true, NextRunAt: at, CreatedAt: at, UpdatedAt: at,
	})
	set := func(text string) error {
		return s.WithTenantProjection(t.Context(), tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `UPDATE secret_rotation_schedules SET last_error = $3 WHERE tenant_id = $1 AND id = $2`, tenantA, scheduleID, text)
			return err
		})
	}
	for _, text := range schedulerhistory.TerminalErrors() {
		if err := set(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	if err := set("password authentication failed for user orders"); err == nil {
		t.Error("the read model took the words of a target")
	}
}
