// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestCBOMEndpointCoverageSurvivesSnapshotReplayAndRecovery(t *testing.T) {
	st, log := newStore(t), openLog(t)
	p := projections.New(st)
	ctx := t.Context()
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	const host = "orders.example.test:443"
	record := func(tenant, status string) events.Event {
		t.Helper()
		body, err := json.Marshal(store.CBOMTLSAssessment{Endpoints: []store.CBOMTLSOutcome{{Location: host, Status: status, Reconciled: status == "observed"}}})
		if err != nil {
			t.Fatal(err)
		}
		e, err := log.Append(ctx, events.Event{ID: events.NewID(), Type: projections.EventCBOMTLSAssessed, TenantID: tenant, Data: body})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	appendPQCObservationEvent(t, log, tenantA, "tenant.registered", map[string]string{"name": "first"})
	appendPQCObservationEvent(t, log, tenantB, "tenant.registered", map[string]string{"name": "second"})
	before := record(tenantA, "observed")
	failed := record(tenantA, "unassessed")
	neighbor := record(tenantB, "partial")
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	read := func(tenant string) store.CBOMTLSCoverage {
		t.Helper()
		items, more, err := st.ListCBOMTLSCoverage(ctx, tenant)
		if err != nil || more || len(items) != 1 {
			t.Fatalf("read coverage %+v more=%t err=%v", items, more, err)
		}
		return items[0]
	}
	want := read(tenantA)
	if want.AttemptID != failed.ID || want.Status != "unassessed" || want.LastObservedAt == nil || want.LastObservedAt.UnixMicro() != before.Time.UnixMicro() {
		t.Fatalf("missing retained history %+v", want)
	}
	assert := func(stage string) {
		t.Helper()
		one, two := read(tenantA), read(tenantB)
		if !reflect.DeepEqual(one, want) || two.Status != "partial" || two.AttemptID != neighbor.ID || two.LastObservedAt != nil || two.Location != host {
			t.Fatalf("%s changed coverage %+v %+v", stage, one, two)
		}
	}
	if err := p.Apply(ctx, before); err != nil {
		t.Fatal(err)
	}
	assert("delayed receipt")
	if count, err := p.Snapshot(ctx); err != nil || count != 2 {
		t.Fatalf("expected two tenant snapshots, got %d, %v", count, err)
	}
	if offset, err := st.LatestSnapshotOffset(ctx); err != nil || offset != neighbor.Sequence {
		t.Fatalf("snapshot covers %d, want %d, %v", offset, neighbor.Sequence, err)
	}
	for _, saved := range []events.Event{failed, neighbor} {
		var id string
		if err := st.SystemPool().QueryRow(ctx, `SELECT payload->'cbom_tls_coverage'->0->>'attempt_id' FROM read_model_snapshots WHERE tenant_id=$1 AND format_version=$2 ORDER BY covered_seq DESC LIMIT 1`, saved.TenantID, store.SnapshotFormatVersion).Scan(&id); err != nil || id != saved.ID {
			t.Fatalf("snapshot is missing the latest CBOM assessment, %v", err)
		}
	}
	truncateReadModelAndCheckpoint(t, st)
	if restored, err := p.RestoreFromSnapshot(ctx, log); err != nil || !restored {
		t.Fatalf("snapshot restored=%t err=%v", restored, err)
	}
	assert("snapshot")
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	assert("event-only rebuild")
	for _, bad := range []string{
		`{"endpoints":[]}`,
		`{"endpoints":[{"location":"orders.example.test:443","status":"unassessed","reconciled":true}]}`,
		`{"endpoints":[{"location":"orders.example.test:443","status":"invented"}]}`,
		`{"endpoints":[{"location":"orders.example.test:443","status":"observed"},{"location":"orders.example.test:443","status":"unassessed"}]}`,
	} {
		f := failed
		f.Sequence += 100
		f.ID = events.NewID()
		f.Data = json.RawMessage(bad)
		if err := p.Apply(ctx, f); err == nil {
			t.Fatalf("accepted invalid outcome %s", bad)
		}
		assert("invalid event")
	}
}
