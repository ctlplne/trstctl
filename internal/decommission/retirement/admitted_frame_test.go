// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"io/fs"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/decommission/depstate"
	_ "trstctl.com/trstctl/internal/decommission/depstate/eventpolicy" // installed dependency event catalog
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

var retirementDB = serving.Databases{ExtraMigrations: []fs.FS{decstore.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(retirementDB.Run(m)) }

func TestRetirementRetainsFrozenTenantEvidenceAcrossRestart(t *testing.T) {
	const tenant = "a1000000-0000-4000-8000-000000000001"
	const neighbor = "b2000000-0000-4000-8000-000000000002"
	const key = "issuing-key"
	ctx := t.Context()
	st := retirementDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	dependencies := decstore.NewDependencyProjection(st)
	retirement := NewProjection(st, orchestrator.NewOutbox(st))
	open := func() (*events.Log, func()) {
		t.Helper()
		log, closeSource := source.Open(t, projections.WithEventProjection(dependencies), projections.WithEventProjection(retirement))
		dependencies.WithEventLookup(log)
		return log, closeSource
	}
	log, closeFirst := open()
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	for _, id := range []string{tenant, neighbor} {
		if err := orch.RegisterTenant(ctx, id, "Retirement customer", "register"); err != nil {
			t.Fatal(err)
		}
	}
	register := func(id, authority, leaf string) events.Event {
		t.Helper()
		ev, err := depstate.Encode(depstate.DependencyRegisteredV1{TenantID: id, KeyID: authority,
			Dependent: depstate.Dependent{Class: depstate.DependentCredential, ID: leaf}, Origin: depstate.RegistrationOriginIssued})
		if err != nil {
			t.Fatal(err)
		}
		stored, err := log.Append(ctx, ev)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	first := register(tenant, key, "leaf-before")
	request := RequestedV1{TenantID: tenant, KeyID: key, TenantPosition: 2} // registration and the first leaf
	register(neighbor, key, "neighbors-leaf")
	unrelated := register(tenant, "other-issuer", "other-leaf")
	closeFirst()
	log, _ = open()
	handler := &Handler{log: log}
	coordinator := NewCoordinator(st, log, retirement)
	check := func(end uint64, wantLater bool) {
		t.Helper()
		frozen, later, err := handler.replayEvidence(ctx, request)
		if err != nil || len(frozen) != 2 || frozen[0].TenantID != tenant || frozen[0].Type != projections.EventTenantRegistered ||
			frozen[1].ID != first.ID || frozen[1].Sequence != first.Sequence || later != wantLater {
			t.Fatalf("frozen facts=%d later=%t want later=%t err=%v", len(frozen), later, wantLater, err)
		}
		changed, err := coordinator.dependencyChangedBetween(ctx, tenant, key, first.Sequence+1, end)
		if err != nil || changed != wantLater {
			t.Fatalf("coordinator changed=%t want=%t err=%v", changed, wantLater, err)
		}
	}
	check(unrelated.Sequence, false)
	last := register(tenant, key, "leaf-after")
	check(last.Sequence, true)
}
