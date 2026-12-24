// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The device list shows its first 200 devices, and its counts cover every device: 250 devices of
// which 30 failed and 20 were never observed read as 30 and 20, not as the share the first page holds.
func TestMDMDeviceCountsCoverMoreDevicesThanTheListShows(t *testing.T) {
	a, st, tenant, _ := newCountsAPI(t)
	ctx := t.Context()
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_device_correlations (tenant_id, mdm, mdm_device_id, serial_number, install_state, updated_at)
			SELECT $1::uuid, 'intune', 'device-' || n, 'SER' || n,
			       CASE WHEN n > 220 THEN 'failed' WHEN n > 200 THEN 'unknown' ELSE 'ok' END,
			       now() - (n || ' minutes')::interval
			  FROM generate_series(1, 250) AS n`, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, body := countsRequest(t, a, tenant, "/api/v1/mdm/devices")
	items, _ := body["items"].([]any)
	if code != http.StatusOK || len(items) != 200 || body["total"] != float64(250) || body["failed"] != float64(30) ||
		body["unobserved"] != float64(20) || body["counts_complete"] != true {
		t.Fatalf("status %d, %d items, total %v, failed %v, unobserved %v, complete %v; want 200 of 250 with 30 failed and 20 unobserved",
			code, len(items), body["total"], body["failed"], body["unobserved"], body["counts_complete"])
	}
}
