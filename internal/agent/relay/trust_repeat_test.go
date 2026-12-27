// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/migration"
)

// A host writes the trust file of a run and stops before its report arrives. The job comes again,
// and the host finds the file that it wrote itself. The guide says that a rollback leaves only "a
// trust file that held the root before the run". A file that did hold the root stays reported as
// such, however often the job comes.
func TestRepeatedTrustJobStillRemovesTheRootItBrought(t *testing.T) {
	root := t.TempDir()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "new root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	path, profile := filepath.Join(root, "next.pem"), connector.LocalOpsConfig{AllowedRoots: []string{root}}
	notes, err := relay.NewHostRollbackStore(t.TempDir(), "11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	job := func(operation string) relay.TrustDistributionReport {
		t.Helper()
		report, err := relay.ExecuteTrustDistribution(t.Context(), profile, relay.TrustDistributionIntent{RunID: "run", WaveID: "w1", IdentityID: "leaf",
			Operation: operation, AnchorPath: path, AnchorPEM: crypto.EncodeCertificatePEM(der), AnchorFingerprint: crypto.SHA256Hex(der)}, notes)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if first := job(relay.TrustInstall); first.AlreadyPresent {
		t.Fatal("setup: the file was there before the run")
	}
	// The report of the first attempt is lost; this is the one that the control plane gets.
	again := job(relay.TrustInstall)
	if again.AlreadyPresent {
		t.Fatal("the second attempt says that the file which the run wrote was there before")
	}

	run, _, err := migration.StartRun(migration.Run{ID: "run", Waves: []migration.RunWave{{ID: "w1", Ordinal: 1, Members: []migration.RunMember{{
		IdentityID: "leaf", Binding: migration.MemberBinding{TrustAnchorPath: path, RequiredAgentID: "agent"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	observe := func(stage migration.ObservationStage, unchanged bool) []migration.Action {
		t.Helper()
		next, actions, err := migration.Observe(run, migration.Observation{WaveID: "w1", IdentityID: "leaf", Stage: stage,
			Verdict: migration.VerdictVerified, HostUnchanged: unchanged})
		if err != nil {
			t.Fatal(err)
		}
		run = next
		return actions
	}
	observe(migration.StageTrust, again.AlreadyPresent) // as Server.recordMigrationResult does
	run, _, err = migration.StartRollback(run, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range observe(migration.StageRollbackSuccessor, false) {
		if action.Kind == migration.ActionRemoveTrust {
			job(relay.TrustRemove)
			observe(migration.StageRollbackTrust, false)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Errorf("the run says %q, and the host still trusts the root that the run brought", run.Status)
	}

	// Somebody else's file with the same root is not the run's to remove.
	if err := os.WriteFile(path, crypto.EncodeCertificatePEM(der), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if found := job(relay.TrustInstall); !found.AlreadyPresent {
			t.Fatal("a file that was there before the run is reported as written by it")
		}
	}
}
