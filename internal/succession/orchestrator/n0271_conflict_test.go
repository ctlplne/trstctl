// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/minter"
	"trstctl.com/trstctl/internal/succession/monitor"
	"trstctl.com/trstctl/internal/succession/orchestrator"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

// N0271: a signer that lost its epoch floor (a restored backup, a clone) mints
// a second, different record for an epoch that is already taken. The record
// table holds one record per epoch, so the second cannot be stored there; it
// used to be dropped with an insert error, and the misissuance monitor never
// saw the pair. It is now kept, and the monitor's scan finds the equivocation.
func TestN0271SecondRecordForAnOccupiedEpochIsKeptAndDetected(t *testing.T) {
	orch, _, cs := setup(t)
	ctx := context.Background()
	const identity = "spiffe://d/n0271"

	first, err := orch.RunSuccession(ctx, tenantA, req(identity), "n0271-first")
	if err != nil || first.Epoch != 1 {
		t.Fatalf("first mint: epoch %d, %v", first.Epoch, err)
	}

	// A second signer with an empty floor and its own keys mints epoch 1 again.
	be := crypto.NewSoftwareBackend()
	pred, err := be.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	rolledBack, err := minter.New(mapResolver{"pred": pred}, be, newMemFloor())
	if err != nil {
		t.Fatal(err)
	}
	second := orchestrator.New(cs, &countingMinter{inner: rolledBack})
	if _, err := second.RunSuccession(ctx, tenantA, req(identity), "n0271-second"); !errors.Is(err, orchestrator.ErrEpochOccupied) {
		t.Fatalf("second mint for the same epoch = %v, want ErrEpochOccupied", err)
	}

	repo := pcasstore.New(cs)
	conflicts, err := repo.ListRecordConflicts(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	var kept []pcasstore.RecordConflict
	for _, c := range conflicts {
		if c.IdentityID == identity {
			kept = append(kept, c)
		}
	}
	if len(kept) != 1 || kept[0].Epoch != 1 || kept[0].Origin != pcasstore.ConflictOriginMint {
		t.Fatalf("kept conflicts = %+v, want the one minted record at epoch 1", kept)
	}
	// The stored record is still the first one.
	stored, found, err := repo.LatestRecord(ctx, tenantA, identity)
	if err != nil || !found || string(stored.Encoded) != string(first.Record) {
		t.Fatalf("the stored record changed: found=%v err=%v", found, err)
	}

	// The monitor, given the stored records and the kept ones, reports it.
	rows, err := repo.ListRecords(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	var records []succession.SuccessionRecord
	for _, row := range rows {
		if row.IdentityID != identity {
			continue
		}
		rec, err := minter.DecodeRecord(row.Encoded)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	rec, err := minter.DecodeRecord(kept[0].Encoded)
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, rec)
	detections, err := monitor.New(map[string][]byte{}, nil).ScanAll(ctx, records)
	if err != nil || len(detections) != 1 {
		t.Fatalf("monitor found %d equivocations (%v), want 1", len(detections), err)
	}
	if got := detections[0].Proof.RecordA.Fields; got.IdentityID != identity || got.Epoch != 1 {
		t.Fatalf("detection names %s epoch %d", got.IdentityID, got.Epoch)
	}

	// Minting the same conflicting bytes again adds nothing; a retry of the
	// first key still replays the stored record.
	if again, err := orch.RunSuccession(ctx, tenantA, req(identity), "n0271-first"); err != nil || !again.Replayed {
		t.Fatalf("replay of the first key: %+v, %v", again.Replayed, err)
	}
}
