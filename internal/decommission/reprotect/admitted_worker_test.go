// SPDX-License-Identifier: BUSL-1.1

package reprotect_test

import (
	"io/fs"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/decommission/depstate"
	_ "trstctl.com/trstctl/internal/decommission/depstate/eventpolicy" // installed dependency event policies
	"trstctl.com/trstctl/internal/decommission/reprotect"
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

var workerDB = serving.Databases{ExtraMigrations: []fs.FS{decstore.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(workerDB.Run(m)) }

func TestReprotect_CompletionEventOneAcrossWorkersAndColdRestart(t *testing.T) {
	st := workerDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	open := func() (*events.Log, func()) {
		t.Helper()
		deps := decstore.NewDependencyProjection(st)
		log, closeSource := source.Open(t, projections.WithEventProjection(deps))
		deps.WithEventLookup(log)
		return log, closeSource
	}
	log, closeSetup := open()
	ev := depstate.ReprotectionCompletedV1{
		TenantID: "11111111-1111-4111-8111-111111111111", KeyID: "ca-a", JobID: "job-a",
		Dependent:              depstate.Dependent{Class: depstate.DependentCredential, ID: "leaf-a"},
		SuccessorKeyID:         "ca-b",
		CredentialSupersession: &depstate.CredentialSupersessionV1{OldCredentialID: "leaf-a", NewCredentialID: "leaf-b"},
	}
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	if err := orch.RegisterTenant(t.Context(), ev.TenantID, "Reprotection operator", "register"); err != nil {
		t.Fatal(err)
	}
	registered, err := depstate.Encode(depstate.DependencyRegisteredV1{
		TenantID: ev.TenantID, KeyID: ev.KeyID, Dependent: ev.Dependent, Origin: depstate.RegistrationOriginIssued,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(t.Context(), registered); err != nil {
		t.Fatal(err)
	}
	closeSetup()
	reprotect.CheckDurableWorkerRedelivery(t, st, ev, open)
}
