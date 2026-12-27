// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// A replica killed during a certificate request leaves its attempt unanswered,
// although a later one issued the certificate. The records settle that by
// themselves, with an event; anything they do not settle still needs a person.
func TestARecordedIssuanceSettlesItsOwnUncertainDelivery(t *testing.T) {
	f := newUncertainFixture(t)
	recorded, _ := f.seedUncertain(t, tenantA, "ca.issue", -1)
	unrecorded, _ := f.seedUncertain(t, tenantA, "ca.issue", -1)
	elsewhere, _ := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	if err := f.s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
			SELECT gen_random_uuid(),tenant_id,'CN=recorded','recorded-'||id,'issue:'||idempotency_key FROM outbox WHERE tenant_id=$1 AND id=ANY($2)`,
			tenantA, []int64{recorded, elsewhere})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.orch.SettleRecordedIssuances(t.Context()); err != nil || n != 1 {
		t.Fatalf("settled %d rows, %v; want the recorded one", n, err)
	}
	if f.markers(t, tenantA, recorded) != 0 || f.markers(t, tenantA, unrecorded) != 1 || f.markers(t, tenantA, elsewhere) != 1 {
		t.Fatalf("markers: recorded %d, unrecorded %d, other destination %d", f.markers(t, tenantA, recorded),
			f.markers(t, tenantA, unrecorded), f.markers(t, tenantA, elsewhere))
	}
	var notes int
	if err := f.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.Type == projections.EventOutboxUncertainDeliverySettled && e.TenantID == tenantA {
			notes++
		}
		return nil
	}); err != nil || notes != 1 {
		t.Fatalf("history holds %d notes, %v", notes, err)
	}
	if n, err := f.orch.SettleRecordedIssuances(t.Context()); err != nil || n != 0 {
		t.Fatalf("second pass settled %d, %v", n, err)
	}
}
