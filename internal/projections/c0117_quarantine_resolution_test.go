// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenancy"
)

// A quarantined tenant is recovered by an audited resolution event that names
// the exact failed event, followed by a rebuild. The rebuild skips only that
// event, projects the tenant's other history, and clears the marker. A later
// unprojectable event quarantines the tenant again (C0117).
func TestQuarantineResolutionRecoversTenantOnRebuildC0117(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	appendEvent := func(e events.Event) events.Event {
		t.Helper()
		got, err := log.Append(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, tenant := range []struct{ id, name string }{{tenantA, "First"}, {tenantB, "Second"}} {
		appendEvent(events.Event{Type: projections.EventTenantRegistered,
			TenantID: tenant.id, Data: tenantRegistered(tenant.name)})
	}
	appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantA, Data: ownerCreated(uuid.NewString(), "Before")})
	poison := appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantA, SchemaVersion: 999, Data: ownerCreated(uuid.NewString(), "Poison")})
	appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantA, Data: ownerCreated(uuid.NewString(), "After")})
	appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantB, Data: ownerCreated(uuid.NewString(), "Second owner")})

	projector := projections.New(st)
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	seq, reason, found, err := st.ProjectionTenantQuarantineMarker(ctx, tenantA)
	if err != nil || !found || seq != poison.Sequence || reason != "unknown_core_schema" {
		t.Fatalf("marker = (%d, %q, %t, %v), want the poison event", seq, reason, found, err)
	}

	resolution := func(failed uint64, reasonCode string) events.Event {
		data, err := json.Marshal(projections.ProjectionTenantQuarantineResolved{
			FailedSequence: failed, ReasonCode: reasonCode,
			Disposition: projections.QuarantineDispositionSkipEvent, Reference: "CASE-117",
		})
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{Type: projections.EventProjectionTenantQuarantineResolved,
			TenantID: tenantA, Data: data}
	}
	// A resolution that names another event recovers nothing. (Sequence
	// poison+2 belongs to the other tenant, so it names no event of this one.)
	appendEvent(resolution(poison.Sequence+2, reason))
	if err := projector.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := st.RequireLiveTenantService(ctx, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("a resolution for another event recovered the tenant: %v", err)
	}

	appendEvent(resolution(poison.Sequence, reason))
	// Ordinary catch-up reads the resolution but cannot repair the skipped
	// history; only a rebuild does.
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := st.RequireLiveTenantService(ctx, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("catch-up alone recovered the tenant: %v", err)
	}
	for round := 1; round <= 2; round++ {
		if err := projector.Rebuild(ctx, log); err != nil {
			t.Fatalf("rebuild %d: %v", round, err)
		}
		if err := st.RequireLiveTenantService(ctx, tenantA); err != nil {
			t.Fatalf("rebuild %d: resolved tenant still unavailable: %v", round, err)
		}
		if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
			t.Fatalf("rebuild %d: marker remains: %t, %v", round, quarantined, err)
		}
		if count := ownerCount(t, st, tenantA); count != 2 {
			t.Fatalf("rebuild %d: resolved tenant owners = %d, want the two valid ones", round, count)
		}
		if count := ownerCount(t, st, tenantB); count != 1 {
			t.Fatalf("rebuild %d: other tenant owners = %d, want 1", round, count)
		}
	}
	// Catch-up and a full re-projection after recovery skip the resolved event
	// rather than quarantining the tenant again.
	appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantA, Data: ownerCreated(uuid.NewString(), "Later")})
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := projector.Project(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := st.RequireLiveTenantService(ctx, tenantA); err != nil {
		t.Fatalf("recovered tenant quarantined again by replay: %v", err)
	}
	if count := ownerCount(t, st, tenantA); count != 3 {
		t.Fatalf("recovered tenant owners = %d, want 3", count)
	}

	// A new unprojectable event is a new quarantine with its own coordinate.
	second := appendEvent(events.Event{Type: projections.EventOwnerCreated,
		TenantID: tenantA, SchemaVersion: 999, Data: ownerCreated(uuid.NewString(), "Poison again")})
	if err := projector.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	seq, _, found, err = st.ProjectionTenantQuarantineMarker(ctx, tenantA)
	if err != nil || !found || seq != second.Sequence {
		t.Fatalf("second marker = (%d, %t, %v), want sequence %d", seq, found, err, second.Sequence)
	}
	if err := projector.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := st.RequireLiveTenantService(ctx, tenantA); !errors.Is(err, tenancy.ErrServiceUnavailable) {
		t.Fatalf("an earlier resolution cleared a later quarantine: %v", err)
	}
}
