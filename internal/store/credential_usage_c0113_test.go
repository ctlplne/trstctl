// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0113OldUsageSourcesArePruned pins that a source a credential has not
// been used from for over 180 days is dropped when the credential is next
// used, while a recent source stays.
func TestC0113OldUsageSourcesArePruned(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "c0113000-0000-4000-8000-000000000001"
	seedTenant(t, s, tenant)
	now := time.Now().UTC().Truncate(time.Microsecond)
	seq := uint64(0)
	use := func(source string, at time.Time) {
		t.Helper()
		seq++
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyCredentialUseTx(ctx, tx, store.CredentialUse{
				TenantID: tenant, Kind: store.CredentialUsageAPIToken, CredentialID: "tok-1",
				SourceKind: "network", Source: source, UsedAt: at,
			}, seq)
		}); err != nil {
			t.Fatal(err)
		}
	}
	use("10.0.0.0/24", now.AddDate(0, 0, -200))
	use("10.1.0.0/24", now.AddDate(0, 0, -10))
	use("10.2.0.0/24", now)
	got, err := s.CredentialUsageSourcesFor(ctx, tenant, store.CredentialUsageAPIToken, []string{"tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, src := range got["tok-1"] {
		seen[src.Source] = true
	}
	if seen["10.0.0.0/24"] || !seen["10.1.0.0/24"] || !seen["10.2.0.0/24"] {
		t.Fatalf("sources after pruning = %v, want the 200-day-old one gone", seen)
	}
}
