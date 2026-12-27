// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A revocation list that failed for good is counted for its CA until a later one is published.
func TestHomeAttentionCountsAFailedRevocationList(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "00440000-0000-4000-8b01-000000000000"
	seedTenant(t, s, tenant)
	publish := func(key, status string) {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status)
				VALUES ($1, $2, ''::bytea, $3, $4)`, tenant, store.CertificateCRLPublicationDestination,
				store.CertificateCRLPublicationDestination+":"+key, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		got, err := s.HomeAttention(ctx, tenant, time.Now(), 0, false)
		if err != nil {
			t.Fatal(err)
		}
		return got.RevocationListsFailed
	}
	publish("e1:ca-1", "delivered")
	publish("e2:ca-1", "failed")
	publish("e3:ca-2", "failed")
	if got := count(); got != 2 {
		t.Fatalf("failed lists = %d, want the two authorities", got)
	}
	publish("e4:ca-1", "delivered")
	if got := count(); got != 1 {
		t.Fatalf("failed lists = %d after the first authority published again", got)
	}
}
