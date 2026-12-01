// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
)

func TestProgressAdmissionChecksEachEventWithoutAdvancingState(t *testing.T) {
	projection := NewProgressProjection(nil)
	ctx := context.Background()
	if err := projection.Validate(ctx, eventspec.Event{Type: "managedkey.command.requested"}); err != nil {
		t.Fatalf("unrelated event admission: %v", err)
	}
	for _, eventType := range []string{
		projections.EventLicensedCryptoMigrationStarted,
		EventCertificateFindingFailed,
		EventCertificateCutoverReleased,
		projections.EventLicensedCryptoMigrationAssetCompleted,
		EventCertificateFindingApplied,
		EventCertificateFindingRenewed,
		EventCertificateFindingRolledBack,
		projections.EventLicensedCryptoMigrationRollbackCompleted,
		EventTLSFindingPrepared,
		EventTLSFindingCompleted,
		EventTLSFindingRollbackCompleted,
		EventTLSFindingFailed,
	} {
		if err := projection.Validate(ctx, eventspec.Event{Type: eventType, Data: []byte("{")}); err == nil {
			t.Errorf("progress event %s accepted invalid input", eventType)
		}
	}
	data, err := json.Marshal(TLSFindingPrepared{RunID: "run", AssetID: "asset", FindingKind: "protocol", TargetID: "target"})
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate(ctx, eventspec.Event{Type: EventTLSFindingPrepared, TenantID: "tenant", Data: data}); err != nil {
		t.Fatalf("valid progress input: %v", err)
	}
	if got := projection.Snapshot("tenant", "run"); len(got) != 0 {
		t.Fatalf("validation changed progress state: %+v", got)
	}
}

func TestProgressAdmissionPreservesExistingRunStart(t *testing.T) {
	projection := NewProgressProjection(nil)
	data, err := json.Marshal(projections.LicensedCryptoMigrationStarted{RunID: "run"})
	if err != nil {
		t.Fatal(err)
	}
	first := eventspec.Event{ID: "first", Type: projections.EventLicensedCryptoMigrationStarted,
		TenantID: "tenant", Sequence: 3, Data: data}
	if err := projection.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	conflict := first
	conflict.ID, conflict.Sequence = "second", 4
	if err := projection.Validate(t.Context(), conflict); err == nil {
		t.Fatal("conflicting run start passed admission")
	}
	if got := projection.RunStartSequence("tenant", "run"); got != first.Sequence {
		t.Fatalf("validation changed retained run start: got %d, want %d", got, first.Sequence)
	}
}
