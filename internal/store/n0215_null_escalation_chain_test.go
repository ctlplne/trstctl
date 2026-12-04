// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// N0215: an old owner row whose escalation_chain is JSON null must not make
// the retention count or its enforcement fail.
func TestN0215RetentionToleratesNullEscalationChain(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name, email, escalation_chain, created_at)
			VALUES ($1, $2, 'team', 'retained:old', '', 'null'::jsonb, now() - interval '10 years')`,
			uuid(tenantA, 2150), tenantA)
		return err
	}); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	run, err := s.SelectPrivacyRetention(ctx, tenantA, uuid(tenantA, 2151), privacy.DefaultRetentionPolicy(), time.Now().UTC())
	if err != nil {
		t.Fatalf("SelectPrivacyRetention with a null escalation chain: %v", err)
	}
	// Every other clause is false for this row, so the chain check is the
	// one that decides; a null chain holds nothing to retain.
	if run.Counts["owners"] != 0 {
		t.Fatalf("owners count = %d, want 0; counts=%v", run.Counts["owners"], run.Counts)
	}
	run.RequestedByRef = privacy.SubjectRef(tenantA, "privacy-admin")
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyPrivacyRetentionEnforcedTx(ctx, tx, run)
	}); err != nil {
		t.Fatalf("ApplyPrivacyRetentionEnforcedTx: %v", err)
	}
}
