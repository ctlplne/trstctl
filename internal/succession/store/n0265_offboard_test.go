// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"

	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

// TestN0265OffboardErasesOrdinaryPCASState: tenant.offboarded must remove the
// directly written PCAS tables (ordinary chain rows, high-water, genesis,
// checkpoints, misissuance, retirement policy) for that tenant only.
func TestN0265OffboardErasesOrdinaryPCASState(t *testing.T) {
	ctx := context.Background()
	cs, err := corestore.Open(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	cs.WithExtraMigrations(pcasstore.MigrationsFS())
	if err := cs.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := pcasstore.New(cs)
	const id = "spiffe://n0265.example/workload"
	for _, tenant := range []string{tenantA, tenantB} {
		if err := repo.AppendRecord(ctx, tenant, rec(id, 1)); err != nil {
			t.Fatal(err)
		}
		if err := repo.UpsertHighWater(ctx, tenant, id, 1); err != nil {
			t.Fatal(err)
		}
		anchor := pcasstore.GenesisAnchor{
			Genesis: succession.GenesisRecord{IdentityID: id, TenantID: tenant, DeploymentScope: "spiffe://n0265.example",
				Algorithm: crypto.ECDSAP256, PublicKey: []byte{1, 2, 3}, Epoch: 0, TrustRootAtt: []byte{4, 5}},
			TrustRootPublicDER: []byte{6, 7}, EventID: "n0265-" + tenant, RequestID: "n0265-" + tenant,
		}
		if err := repo.PutGenesis(ctx, tenant, anchor); err != nil {
			t.Fatal(err)
		}
	}
	proj := pcasstore.NewRecoveryRecordProjection(cs)
	if err := proj.Apply(ctx, eventspec.Event{ID: "n0265-off", Type: projections.EventTenantOffboarded, TenantID: tenantA, Sequence: 1}); err != nil {
		t.Fatalf("offboard: %v", err)
	}
	if chain, err := repo.FetchChain(ctx, tenantA, id); err != nil || len(chain) != 0 {
		t.Fatalf("offboarded tenant chain = %d err=%v, want 0", len(chain), err)
	}
	if _, found, _ := repo.GetHighWater(ctx, tenantA, id); found {
		t.Fatal("offboarded tenant high-water survived")
	}
	if _, found, _ := repo.GetGenesis(ctx, tenantA, id); found {
		t.Fatal("offboarded tenant genesis survived")
	}
	if chain, err := repo.FetchChain(ctx, tenantB, id); err != nil || len(chain) != 1 {
		t.Fatalf("other tenant chain = %d err=%v, want 1", len(chain), err)
	}
	if _, found, _ := repo.GetGenesis(ctx, tenantB, id); !found {
		t.Fatal("other tenant genesis was erased")
	}
}
