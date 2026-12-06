// SPDX-License-Identifier: LicenseRef-trstctl-EE

package billing_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/usage"
)

// C0208: an unchanged customer is not recounted and takes no projection lock,
// so a held lock does not stall the sweep; a new mint is counted on the next
// sweep, and a meter row changed behind the sweep's back is put right.
func TestC0208UnchangedCustomerNeedsNoProjectionLock(t *testing.T) {
	pg, cs := newBillingStoreOn(t, "billing_issuance_c0208")
	_, _, orch := billingHistory(t, cs)
	ctx := t.Context()
	hour := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	billingRecordAt(t, orch, quotaTenant, hour.Add(time.Minute))
	if err := pg.RefreshIssuedCounters(ctx); err != nil {
		t.Fatal(err)
	}
	assertIssuedHour(t, pg, quotaTenant, hour, 1)

	// Hold the deployment-wide projection lock, as a long rebuild would.
	release := make(chan struct{})
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- cs.WithProjectionLock(context.WithoutCancel(ctx), func(context.Context) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	sweep, stop := context.WithTimeout(ctx, 3*time.Second)
	err := pg.RefreshIssuedCounters(sweep)
	stop()
	close(release)
	if lockErr := <-done; lockErr != nil {
		t.Fatal(lockErr)
	}
	if err != nil {
		t.Fatalf("an unchanged customer waited on the projection lock: %v", err)
	}

	billingRecordAt(t, orch, quotaTenant, hour.Add(2*time.Minute))
	if err := pg.RefreshIssuedCounters(ctx); err != nil {
		t.Fatal(err)
	}
	assertIssuedHour(t, pg, quotaTenant, hour, 2)

	if err := cs.WithTenant(ctx, quotaTenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE provider_usage_meters SET value=99 WHERE tenant_id=$1 AND meter=$2`, quotaTenant, usage.MeterCertificatesIssued)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := pg.RefreshIssuedCounters(ctx); err != nil {
		t.Fatal(err)
	}
	assertIssuedHour(t, pg, quotaTenant, hour, 2)
}
