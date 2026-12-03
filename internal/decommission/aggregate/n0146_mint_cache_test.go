// SPDX-License-Identifier: BUSL-1.1

package aggregate

import (
	"context"
	"errors"
	"testing"
)

// TestN0146MintCacheIsBoundedAndRefusesADifferentRecordAtTheSameKey: the replay
// cache is keyed by tenant, ledger position and leaf root. A second request at
// that key with other committed fields must be refused, not answered with the
// first signature, and the cache must not grow with caller-chosen positions.
func TestN0146MintCacheIsBoundedAndRefusesADifferentRecordAtTheSameKey(t *testing.T) {
	ctx := context.Background()
	perKey := newPerKeyMinter(t)
	minter := newAggregateMinter(t)
	leaf := mustMintPerKey(t, ctx, perKey, "tenant-a", "key://tenant-a/root-ca", 41, "audit-head-root")
	request := func(position uint64, head string) MintRequest {
		return MintRequest{
			TenantID:                "tenant-a",
			Records:                 []LeafInput{{KeyClass: "x509-ca", Record: leaf}},
			AuditChainHead:          head,
			InventoryLedgerPosition: position,
			InventoryKeyIDs:         []string{"key://tenant-a/root-ca"},
			GovernanceEvidenceRefs:  []string{"governance:evidence-pack/vdec/offboarding/tenant-a"},
		}
	}
	first, err := minter.Mint(ctx, request(7, "head-one"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := minter.Mint(ctx, request(7, "head-one"))
	if err != nil || string(again.Signature) != string(first.Signature) {
		t.Fatalf("an identical replay must return the first record: %v", err)
	}
	if _, err := minter.Mint(ctx, request(7, "head-two")); !errors.Is(err, ErrMintConflict) {
		t.Fatalf("a different audit head at the same key was answered instead of refused: %v", err)
	}
	for position := uint64(100); position < 100+maxMintedRecords+50; position++ {
		if _, err := minter.Mint(ctx, request(position, "head-one")); err != nil {
			t.Fatal(err)
		}
	}
	if len(minter.minted) > maxMintedRecords || len(minter.order) != len(minter.minted) {
		t.Fatalf("replay cache holds %d records (order %d), cap %d", len(minter.minted), len(minter.order), maxMintedRecords)
	}
}
