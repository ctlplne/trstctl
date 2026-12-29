// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A rollback that takes a replacement back puts the certificate from before into service and
// takes the replacement's out. A revoked certificate stays revoked, and one that was also
// delivered to another destination is still in use there.
func TestRestoredByRollbackKeepsRevokedAndElsewhereServed(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const identity, before = "77700000-0000-4000-8000-000000000001", "77700000-0000-4000-8000-000000000002"
	old, here, elsewhere := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	at := time.Now().UTC()
	exec := func(query string, args ...any) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO owners (id, tenant_id, kind, name) VALUES ($2, $1, 'team', 'restored')`, tenantA, before)
	for _, id := range []string{identity, before} {
		exec(`INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, attributes)
			VALUES ($2, $1, 'x509_certificate', $4, $3, 'deployed', '{}')`, tenantA, id, before, id)
	}
	for i, certificate := range []struct{ fingerprint, status string }{{old, "superseded"}, {here, "active"}, {elsewhere, "active"}} {
		exec(`INSERT INTO certificates (id, tenant_id, subject, issuer, serial, fingerprint, status) VALUES (gen_random_uuid(), $1, 'CN=x', 'CN=ca', $2, $3, $4)`,
			tenantA, string(rune('1'+i)), certificate.fingerprint, certificate.status)
	}
	receipt := func(sequence int, destination, target, status, fingerprint string) {
		exec(`INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, idempotency_key, created_at, updated_at, latest_event_sequence)
			VALUES (gen_random_uuid(), $1, $2, $3, 'nginx', $4, $5, $6, $7, $8, $8, $9)`,
			tenantA, identity, destination, target, fingerprint, status, status+target+fingerprint, at, sequence)
	}
	receipt(1, "connector.deploy", "web", "verified", here)
	receipt(2, "connector.deploy", "web", "verified", elsewhere)
	receipt(3, "connector.deploy", "other", "verified", elsewhere)
	receipt(4, "connector.rollback", "web", "rolled_back", old)
	read := func() (restored string, superseded []string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			change, err := s.CertificatesRestoredByRollbackTx(ctx, tx, tenantA, identity, "web", old)
			restored, superseded = change.Restored, change.Superseded
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return restored, superseded
	}
	if restored, superseded := read(); restored != old || !slices.Equal(superseded, []string{here}) {
		t.Fatalf("restored %q, superseded %v", restored, superseded)
	}
	// Revoked since the read: applying what was read leaves both revoked.
	exec(`UPDATE certificates SET status = 'revoked' WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])`, tenantA, []string{old, here})
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyCertificateInServiceAgainTx(ctx, tx, tenantA, old, []string{here}, at)
	}); err != nil {
		t.Fatal(err)
	}
	for _, fingerprint := range []string{old, here} {
		if got, err := s.GetCertificateByFingerprint(ctx, tenantA, fingerprint); err != nil || got.Status != "revoked" {
			t.Fatalf("a revoked certificate is %s: %v", got.Status, err)
		}
	}
	if restored, superseded := read(); restored != "" || len(superseded) != 0 {
		t.Fatalf("after revocation: restored %q, superseded %v", restored, superseded)
	}
}
