// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A token that is limited to one authority and one rule comes back from a snapshot with its
// limit. Without it the same token would issue under every rule of the tenant.
func TestAPITokenLimitSurvivesASnapshot(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	seedTwoTenants(t, s)
	const id, hash = "67300000-0000-4000-8000-0000000000d1", "limited-token-hash"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyAPITokenCreatedTx(ctx, tx, store.APITokenRecord{ID: id, TenantID: tenantA, TokenHash: hash, Subject: "cluster-issuer",
			Scopes: []string{"certs:issue"}, CreatedAt: time.Now().UTC(), LimitAuthorityID: "ca-of-the-cluster", LimitProfileName: "cluster-leaf", EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	limited := func(when string) {
		t.Helper()
		got, err := s.LookupAPITokenByHash(ctx, hash)
		if err != nil || got.LimitAuthorityID != "ca-of-the-cluster" || got.LimitProfileName != "cluster-leaf" {
			t.Fatalf("%s the token is limited to %q under %q (%v)", when, got.LimitAuthorityID, got.LimitProfileName, err)
		}
	}
	limited("before the snapshot")
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("snapshots=%d err=%v", count, err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	limited("after the restore")
}
