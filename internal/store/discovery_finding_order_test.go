// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestDiscoveryFindingOrderedPages(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	refs := []string{"zulu", "bravo", "alpha", "bravo", "charlie", "omitted"}
	scores := []int{30, 10, 10, 90, 10, 100}
	for _, tenant := range []string{tenantA, tenantB} {
		err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			src, run := uuid(tenant, 301), uuid(tenant, 302)
			if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: src, TenantID: tenant, Kind: "agent", Name: "ordered", Config: []byte("{}"), CreatedAt: now, UpdatedAt: now}); err != nil {
				return err
			}
			if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: run, TenantID: tenant, SourceID: src, Status: "queued", CreatedAt: now}); err != nil {
				return err
			}
			for i, ref := range refs {
				id := uuid(tenant, 400+i)
				kind := "certificate"
				if i == 5 {
					kind = "other"
				}
				if err := s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: id, TenantID: tenant, RunID: run, SourceID: src, Kind: kind, Ref: ref, Provenance: "agent", Fingerprint: "fp-" + id, RiskScore: scores[i], Metadata: []byte("{}"), DiscoveredAt: now}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for order, indices := range map[string][]int{
		"":        {0, 1, 2, 3, 4},
		"ref_asc": {2, 1, 3, 4, 0}, "ref_desc": {0, 4, 3, 1, 2},
		"risk_asc": {1, 2, 4, 0, 3}, "risk_desc": {3, 0, 4, 2, 1},
	} {
		t.Run("order="+order, func(t *testing.T) {
			filter := store.DiscoveryFindingFilter{Kind: "certificate", Order: order}
			var want, got []string
			for _, index := range indices {
				want = append(want, uuid(tenantA, 400+index))
			}
			after := store.ZeroUUID
			for len(got) <= len(want) {
				rows, err := s.ListDiscoveryFindingsFiltered(ctx, tenantA, filter, after, 2)
				if err != nil {
					t.Fatal(err)
				}
				if len(rows) == 0 {
					break
				}
				if len(rows) > 2 {
					t.Fatalf("unbounded page of %d", len(rows))
				}
				for _, r := range rows {
					got = append(got, r.ID)
					after = r.ID
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if order != "" {
				rows, err := s.ListDiscoveryFindingsFiltered(ctx, tenantA, filter, uuid(tenantB, 401), 2)
				if err != nil || len(rows) != 0 {
					t.Fatalf("foreign cursor returned %d rows, err=%v", len(rows), err)
				}
			}
		})
	}
	if _, err := s.ListDiscoveryFindingsFiltered(ctx, tenantA, store.DiscoveryFindingFilter{Order: "other"}, store.ZeroUUID, 1); err == nil {
		t.Fatal("unexpected ordering accepted")
	}
}
