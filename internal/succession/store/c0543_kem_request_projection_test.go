// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

// C0543: the job row keeps the raw inventory position (RLS-protected, it bounds
// the re-wrap in SQL) whichever form the request event carries it in, and an
// event whose field has the wrong shape for its schema version is a
// deterministic rejection of that one event, never a position.
func TestKEMRequestProjectionResolvesTheInventoryReference(t *testing.T) {
	ctx := context.Background()
	cs, err := corestore.Open(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cs.Close)
	cs.WithExtraMigrations(pcasstore.MigrationsFS())
	if err := cs.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := pcasstore.New(cs)
	const raw = uint64(31_337)
	ref := projections.EventSequenceRef(tenantA, raw)
	digest := bytes.Repeat([]byte{7}, 32)
	stages := []string{"default"}
	event := func(id string, p succession.Payload) eventspec.Event {
		t.Helper()
		e, err := succession.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		e.ID = succession.KEMRewrapRequestEventID(tenantA, id)
		e.Sequence = 500
		return e
	}
	inventory := func(id string) (uint64, bool) {
		t.Helper()
		var got int64
		err := cs.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT inventory_sequence FROM pcas_rewrap_job
				WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND job_id = $1`, id).Scan(&got)
		})
		return uint64(got), err == nil // #nosec G115 -- a non-negative stream position (CWE-190)
	}

	v2 := event("proj-v2", succession.KEMRewrapRequestedV2{TenantID: tenantA, IdentityID: "spiffe://qa.local/proj-v2", PredecessorEpoch: 1,
		RequestID: "proj-v2", RequestDigest: digest, Stages: stages, InventoryRef: ref})
	if err := repo.ApplyKEMRewrapRequestedEvent(ctx, v2); err != nil {
		t.Fatal(err)
	}
	if got, ok := inventory("proj-v2"); !ok || got != raw {
		t.Fatalf("version 2 job inventory = (%d, %v), want the raw position %d", got, ok, raw)
	}
	v1 := event("proj-v1", succession.KEMRewrapRequestedV1{TenantID: tenantA, IdentityID: "spiffe://qa.local/proj-v1", PredecessorEpoch: 1,
		RequestID: "proj-v1", RequestDigest: digest, Stages: stages, InventorySequence: raw})
	if err := repo.ApplyKEMRewrapRequestedEvent(ctx, v1); err != nil {
		t.Fatal(err)
	}
	if got, ok := inventory("proj-v1"); !ok || got != raw {
		t.Fatalf("retained version 1 job inventory = (%d, %v), want %d", got, ok, raw)
	}

	rawUnderV2 := event("proj-bad-1", succession.KEMRewrapRequestedV2{TenantID: tenantA, IdentityID: "spiffe://qa.local/proj-bad-1", PredecessorEpoch: 1,
		RequestID: "proj-bad-1", RequestDigest: digest, Stages: stages, InventoryRef: raw})
	if err := repo.ApplyKEMRewrapRequestedEvent(ctx, rawUnderV2); !errors.Is(err, projections.ErrTenantProjectionData) {
		t.Fatalf("a raw position under the reference version: %v, want ErrTenantProjectionData", err)
	}
	refUnderV1 := event("proj-bad-2", succession.KEMRewrapRequestedV1{TenantID: tenantA, IdentityID: "spiffe://qa.local/proj-bad-2", PredecessorEpoch: 1,
		RequestID: "proj-bad-2", RequestDigest: digest, Stages: stages, InventorySequence: ref})
	if err := repo.ApplyKEMRewrapRequestedEvent(ctx, refUnderV1); !errors.Is(err, projections.ErrTenantProjectionData) {
		t.Fatalf("a reference under the raw version: %v, want ErrTenantProjectionData", err)
	}
	// A future version never reaches the row: the decoder refuses it.
	future := v2
	future.SchemaVersion = succession.KEMRewrapRequestedSchemaV2 + 1
	if err := repo.ApplyKEMRewrapRequestedEvent(ctx, future); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("a future version: %v, want ErrUnknownSchemaVersion", err)
	}
}
