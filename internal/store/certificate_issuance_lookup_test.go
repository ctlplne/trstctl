// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Explain the actual statements the three readers send. PostgreSQL can switch
// a frequently prepared query to a generic plan, which cannot infer that an
// unknown argument satisfies the issuance index's nonempty-key predicate.
func TestCertificateIssuanceLookupsUseIndexWithGenericPlan(t *testing.T) {
	ctx := t.Context()
	s, trace := tracedStore(t)
	const identity = "c3060000-0000-4000-8000-000000000001"
	const key = "issue:transition:100"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "issuance lookup"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint, issuance_idempotency_key, serial)
			SELECT gen_random_uuid(), $1, 'fixture', 'fp-' || n, CASE WHEN n=1 THEN '' ELSE 'issue:transition:' || n END, n::text
			FROM generate_series(1, 4096) n`, tenantA)
		if err != nil {
			return err
		}
		return s.AppendIdentityTransitionTx(ctx, tx, tenantA, store.IdentityTransition{
			IdentityID: identity, Seq: 1, FromState: "requested", ToState: "issued",
			EventType: "identity.issued", IdempotencyKey: "100", OccurredAt: time.Now(),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE certificates"); err != nil {
		t.Fatal(err)
	}
	trace.take()
	trace.takeBatched()
	certs, err := s.ListCertificatesByIssuanceIdempotencyKey(ctx, tenantA, key)
	if err != nil || len(certs) != 1 || certs[0].Serial != "100" {
		t.Fatalf("issuance list returned %d records, err=%v", len(certs), err)
	}
	leaf, err := s.GetIssuedCertificateRecovery(ctx, tenantA, key)
	if err != nil || leaf.Serial != "100" {
		t.Fatalf("recovered serial=%q, err=%v", leaf.Serial, err)
	}
	result, err := s.GetIdentityIssuanceResult(ctx, tenantA, identity, "100")
	if err != nil || result.Certificate == nil || result.Certificate.Serial != "100" {
		t.Fatalf("accepted transition did not return its certificate, err=%v", err)
	}
	statements := append(trace.take(), trace.takeBatched()...)
	lookups := 0
	for _, statement := range statements {
		if !strings.Contains(statement, "FROM certificates") {
			continue
		}
		lookups++
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
				return err
			}
			if _, err := tx.Conn().Prepare(ctx, "issuance_lookup_test", statement); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "EXPLAIN EXECUTE issuance_lookup_test('"+tenantA+"', '"+key+"')")
			if err != nil {
				return err
			}
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			plan := strings.Join(lines, "\n")
			if !strings.Contains(plan, "certificates_issuance_idempotency_idx") {
				t.Errorf("issuance lookup misses its index under a generic plan:\n%s", plan)
			}
			return tx.Conn().Deallocate(ctx, "issuance_lookup_test")
		}); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 3 {
		t.Fatalf("explained %d certificate lookups, want 3", lookups)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantA, ""); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("empty key must neither recover inventory nor authorize fresh issuance, err=%v", err)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantB, key); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other tenant recovered certificate, err=%v", err)
	}
	if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Fingerprint: "duplicate", IssuanceIdempotencyKey: key}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetIssuedCertificateRecovery(ctx, tenantA, key); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("duplicate issuance did not report conflict, err=%v", err)
	}
	if _, err := s.GetIdentityIssuanceResult(ctx, tenantA, identity, "100"); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("ambiguous identity result did not report conflict, err=%v", err)
	}
	certs, err = s.ListCertificatesByIssuanceIdempotencyKey(ctx, tenantA, key)
	if err != nil || len(certs) != 2 {
		t.Fatalf("issuance list returned %d records for shared key, err=%v", len(certs), err)
	}
}
