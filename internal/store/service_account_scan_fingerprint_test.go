// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The scan fingerprint is what lets a sealed rotation reuse an inventory it
// already proved. It must change with every column the row is read through,
// stay the same for an unchanged row, and be tenant-scoped (A267).
func TestServiceDependentScanFingerprintTracksEveryReadColumnA267(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const account = "56910000-0000-4000-8000-000000000001"
	const agent = "56910000-0000-4000-8000-000000000002"
	const run = "56910000-0000-4000-8000-000000000003"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Fingerprint"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO service_account_host_scans(tenant_id,id,account_id,agent_id,intent,binding_digest,status,queued_by,queued_at,queued_event_id) VALUES($1,$2,$3,$4,'{"native":"exact"}',$5,'queued','operator',now(),$2)`, tenantA, run, account, agent, strings.Repeat("a", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		got, err := s.ServiceDependentScanFingerprint(ctx, tenantA, run)
		if err != nil || len(got) != 64 {
			t.Fatalf("fingerprint = (%q, %v)", got, err)
		}
		return got
	}
	seen := map[string]string{read(): "the inserted row"}
	if again := read(); seen[again] == "" {
		t.Fatal("an unchanged row has two fingerprints")
	}
	for _, change := range []string{
		`intent='{"native":"other"}'`, `status='complete'`, `queued_by='someone'`, `queued_at=queued_at + interval '1 second'`,
		`queued_event_id='56910000-0000-4000-8000-000000000009'`, `outbox_id=7`, `report='{"run_id":"x"}'`, `report='{"run_id":"y"}'`,
		`report_digest='` + strings.Repeat("b", 64) + `'`, `failure='f'`, `service_count=1`, `task_count=1`, `pool_count=1`,
		`received_at=now()`, `observed_at=now()`, `receipt_job_id=3`, `job_attempt=2`, `receipt_statement='s'`,
		`receipt_signature='sig'`, `signer_fingerprint='fp'`, `observed_event_id='56910000-0000-4000-8000-00000000000a'`,
	} {
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE service_account_host_scans SET `+change+` WHERE tenant_id=$1 AND id=$2`, tenantA, run)
			return err
		}); err != nil {
			t.Fatalf("%s: %v", change, err)
		}
		got := read()
		if earlier := seen[got]; earlier != "" {
			t.Fatalf("changing %s left the fingerprint of %s", change, earlier)
		}
		seen[got] = change
	}
	if _, err := s.ServiceDependentScanFingerprint(ctx, tenantB, run); !errors.Is(err, store.ErrServiceDependentScanNotFound) {
		t.Fatalf("another tenant's read = %v, want not found", err)
	}
}
