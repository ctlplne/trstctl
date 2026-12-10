// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A graph reader with access permission rechecks current broker evidence on
// every inventory reuse. Ordinary certificates do not carry that evidence.
func TestGraphAccessEvidenceReadsOnlyBrokerCertificates(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint)
			SELECT gen_random_uuid(),$1,'ordinary','graph-access-' || n
			FROM generate_series(1,16384) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint, broker_issuance)
				VALUES (gen_random_uuid(),$1,'broker','graph-broker',jsonb_build_object('subject', ($1::uuid)::text))`, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE certificates"); err != nil {
		t.Fatal(err)
	}
	tracer := &queryRecorder{from: "certificates"}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(tracer), store.WithPoolSizes(store.PoolSizes{Request: 1}))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var listing store.GraphListingInventory
	// A fresh PostgreSQL session commits its origin marker before reusing it.
	for range 3 {
		listing, err = reader.ReadGraphListingInventory(ctx, tenantA, true, listing.Version)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !listing.Reused || len(listing.Broker) != 1 || listing.Broker[0].BrokerIssuance == nil || listing.Broker[0].BrokerIssuance.Subject != tenantA {
		t.Fatalf("reused=%t, got %d broker certificates for the requesting tenant", listing.Reused, len(listing.Broker))
	}
	q := tracer.take(t)
	if !strings.Contains(q.sql, "AND broker_issuance IS NOT NULL") {
		t.Fatal("cached graph did not read the current broker evidence")
	}
	pages := genericTenantPlanBuffers(t, s, q)
	t.Logf("reading one broker record among 16,384 ordinary certificates touched %d buffers", pages)
	if pages > 16 {
		t.Fatalf("sparse broker lookup touched %d buffers, want at most 16", pages)
	}
}
