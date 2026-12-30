// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"io/fs"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/server"
)

// This file carries no build tag on purpose: it runs under -tags trstctl_core
// too, which is the proof that the core families attach without ee/ and
// without a license.

func TestAttachFamiliesMountsEveryFamilyInEveryBuild(t *testing.T) {
	deps := &server.Deps{}
	if err := attachFamilies(&config.Config{}, nil, deps); err != nil {
		t.Fatalf("attachFamilies: %v", err)
	}
	if !deps.EnablePCAS || len(deps.LicensedBackgroundWorkers) == 0 {
		t.Fatal("PCAS did not attach: EnablePCAS unset or no succession workers")
	}
	if deps.BrokerIssuancePrecondition == nil || deps.BrokerTaskEnvelopeGate == nil {
		t.Fatal("AGID did not attach the chain-bound broker issuance precondition and task-envelope gate")
	}
	if !hasBackgroundWorker(deps, "xrec.rounds") || deps.IssuanceAdmission == nil {
		t.Fatal("XREC did not attach the round scheduler and issuance admission")
	}
	if len(deps.LicensedProjectionOptions) == 0 {
		t.Fatal("no family registered a projection (XREC drift, VDEC retirement, PQC migration expected)")
	}
	if deps.LicensedLeafSigner == nil || deps.LicensedCSRInspector == nil || deps.LicensedCSRParser == nil || deps.LicensedSPIFFESVIDFactory == nil {
		t.Fatal("PQC did not attach the leaf signer, CSR inspector/parser, and SPIFFE SVID factory")
	}
	if deps.LicensedAPIOptionsFactory == nil || deps.LicensedOutboxFactory == nil {
		t.Fatal("the families did not compose API and outbox factories")
	}
}

// TestAttachVerifiableDecommissionMountsBothSeams is the AUD-2/AUD-3 attach
// regression: the VDEC stage must mount BOTH the re-protection outbox handler
// AND the API options factory (retirement checklist source + the re-protection
// start route, the handler's only production producer). Mounting just the
// outbox factory is exactly the defect the unreachable-capability audit found:
// a consumer with no producer and a served route with no source.
func TestAttachVerifiableDecommissionMountsBothSeams(t *testing.T) {
	deps := &server.Deps{}
	if err := attachVerifiableDecommission(nil, deps); err != nil {
		t.Fatalf("attachVerifiableDecommission: %v", err)
	}
	if deps.LicensedOutboxFactory == nil {
		t.Fatal("VDEC attach did not mount the re-protection outbox handler factory")
	}
	if deps.LicensedAPIOptionsFactory == nil {
		t.Fatal("VDEC attach did not mount the API options factory (checklist source + reprotect route)")
	}
	if len(deps.LicensedProjectionOptions) != 2 {
		t.Fatalf("VDEC attach mounted %d projection options, want retirement and CA dependency replay projections", len(deps.LicensedProjectionOptions))
	}
	opts, err := deps.LicensedAPIOptionsFactory(server.LicensedAPIOptionsDeps{})
	if err != nil {
		t.Fatalf("VDEC API options factory: %v", err)
	}
	if len(opts) != 3 {
		t.Fatalf("VDEC API options factory yielded %d options, want 3 (checklist source, routes, schemas)", len(opts))
	}
}

func hasBackgroundWorker(deps *server.Deps, name string) bool {
	for _, worker := range deps.LicensedBackgroundWorkers {
		if worker != nil && worker.Name() == name {
			return true
		}
	}
	return false
}

// KMIP is free core: attachFamilies mounts the factory in every build (this
// file runs under -tags trstctl_core too), and attachAll with no license at all
// still leaves it attached. Neither the BYOK feature nor a build tag gates it.
func TestKMIPAttachesInEveryBuildWithoutLicense(t *testing.T) {
	deps := &server.Deps{}
	if err := attachFamilies(&config.Config{}, nil, deps); err != nil {
		t.Fatalf("attachFamilies: %v", err)
	}
	if deps.KMIPFactory == nil {
		t.Fatal("attachFamilies left the KMIP factory unset; KMIP must attach in every build")
	}
	deps = &server.Deps{}
	if err := attachAll(context.Background(), &config.Config{}, nil, license.Community(), deps); err != nil {
		t.Fatalf("attachAll with the community license: %v", err)
	}
	if deps.KMIPFactory == nil {
		t.Fatal("an unlicensed attachAll must still attach the KMIP factory")
	}
}

// All three services, their original and follow-up migrations and the relay receiver must be present
// exactly once in both distributions, even on a never-licensed installation.
func TestCoreOperationalServices(t *testing.T) {
	deps := &server.Deps{}
	if err := attachAll(t.Context(), &config.Config{}, nil, license.Community(), deps); err != nil {
		t.Fatal(err)
	}
	workers := map[string]int{}
	for _, w := range deps.LicensedBackgroundWorkers {
		workers[w.Name()]++
	}
	for _, name := range []string{"estate_collector", "adcs_forest_reader", "cmdb_sync"} {
		if workers[name] != 1 {
			t.Errorf("got %d workers for %s", workers[name], name)
		}
	}
	if deps.ADCSForestPages == nil {
		t.Error("forest read pages have no receiver")
	}
	count := map[string]int{}
	for _, source := range extraMigrationSources() {
		if err := fs.WalkDir(source, ".", func(_ string, d fs.DirEntry, err error) error {
			if err == nil {
				count[d.Name()]++
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"945001_estate.sql", "945002_estate_records.sql", "945003_estate_schedule.sql", "945004_estate_worker_protocol.sql",
		"950001_adcs_forests.sql", "950002_adcs_forest_schedule.sql", "950003_adcs_forest_snapshots.sql", "950004_adcsforests_worker_protocol.sql",
		"950005_adcs_retirement_baseline.sql",
		"955001_cmdb_sync.sql", "955002_cmdb_preview.sql", "955003_cmdb_pending_creates.sql", "955004_cmdbsync_worker_protocol.sql",
	} {
		if count[name] != 1 {
			t.Errorf("found %d copies of %s", count[name], name)
		}
	}
}
