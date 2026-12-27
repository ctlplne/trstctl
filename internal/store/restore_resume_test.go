// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A second attempt of the same restore goes on in the database that the first
// one filled: the deliveries in it came out of the backup, and every stage runs
// again. The certificate requests that were open at the backup end for a person,
// because any of them may have been signed afterwards.
func TestFullRestoreResumesAndHoldsOpenCertificateRequests(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	marker := store.RestoreMarker{
		OperationID:    "a7770000-0000-4000-8000-000000009852",
		ArtifactSHA256: strings.Repeat("e", 64), EventCut: 12,
		DeploymentID: "restore-resume-target",
	}
	if err := s.BeginFullRestore(ctx, marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.SystemPool().Exec(context.Background(),
			`DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1`, store.RestoreControlTenantID)
	})
	phases := []string{"artifacts_restored", "event_partial", "postgres_imported", "pair_verified", "final_rebuild"}
	for _, phase := range phases {
		if err := s.AdvanceFullRestore(ctx, marker, phase); err != nil {
			t.Fatal(err)
		}
	}
	// What the backup brought back: requests in every state, one of them with its
	// certificate on record, and one delivery whose outcome nobody knows.
	insert := func(tenant, key, destination, to, status string, pending string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,status,attempts,receiver_pending_ids)
				VALUES($1,$2,convert_to(json_build_object('to',$3::text)::text,'UTF8'),$4,$5,1,$6::uuid[])`,
				tenant, destination, to, key, status, pending)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	lost := `{00000000-0000-0000-0000-000000000226}`
	insert(tenantA, "open-first", "ca.issue", "issued", "processing", lost)
	insert(tenantA, "open-queued", "ca.issue", "issued", "pending", `{}`)
	insert(tenantB, "open-renewal", "ca.renew", "renewing", "pending", `{}`)
	insert(tenantB, "open-host", "endpoint.renew", "", "pending", `{}`)
	insert(tenantA, "recorded", "ca.issue", "issued", "processing", `{}`)
	insert(tenantA, "observation", "ca.issue", "", "pending", `{}`)
	insert(tenantA, "done", "ca.issue", "issued", "delivered", `{}`)
	insert(tenantA, "a-notice", "notification.expiry", "", "pending", `{}`)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
			VALUES(gen_random_uuid(),$1,'CN=recorded','recorded-fingerprint','issue:recorded')`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	const caID = "c4000000-0000-4000-8000-0000000000c5"
	published := time.Now().UTC()
	if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: 4, DER: []byte{0x30, 0x00},
		ThisUpdate: published, NextUpdate: published.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// The second attempt: the same backup into the same database.
	if err := s.BeginFullRestore(ctx, marker); err != nil {
		t.Fatalf("second attempt into the half restored database: %v", err)
	}
	for _, phase := range phases {
		if err := s.AdvanceFullRestore(ctx, marker, phase); err != nil {
			t.Fatalf("second attempt, stage %s: %v", phase, err)
		}
	}
	if err := s.FinishFullRestoreAt(ctx, marker, true, time.Now().UTC()); err != nil {
		t.Fatalf("finish the second attempt: %v", err)
	}

	if list, found, err := s.LatestCRL(ctx, tenantA, caID); err != nil || !found || list.NextUpdate.After(time.Now().Add(time.Minute)) {
		t.Fatalf("the list of the backup is still valid until %s (%v); it must not be served again", list.NextUpdate, err)
	}

	want := map[string]string{
		"open-first": "failed", "open-queued": "failed", "open-renewal": "failed", "open-host": "failed",
		"recorded": "processing", "observation": "pending", "done": "delivered", "a-notice": "pending",
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT idempotency_key,status,coalesce(last_error,'') FROM outbox WHERE tenant_id=$1`, tenant)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var key, status, reason string
				if err := rows.Scan(&key, &status, &reason); err != nil {
					return err
				}
				if status != want[key] || (status == "failed") != (reason == store.OpenAtRestoreClass) {
					t.Errorf("request %s after the restore is %s (%q), want %s", key, status, reason, want[key])
				}
				delete(want, key)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(want) != 0 {
		t.Fatalf("rows not found: %v", want)
	}
}
