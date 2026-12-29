// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// C0264: contain, replace, purge. The compromised leaf was replaced by a
// successor deploy, so it is the ledger's retained predecessor while the
// target serves the successor. The purge must wipe the predecessor slot and
// leave the successor restorable and installed.
func TestC0264PurgeAfterReplacementWipesThePredecessorSlot(t *testing.T) {
	f := newPurgeFixture(t, "nginx", nil)
	cert := filepath.Join(f.root, "tls", "server.crt")
	key := filepath.Join(f.root, "tls", "server.key")
	cfg, _ := json.Marshal(map[string]string{"cert_path": cert, "key_path": key})
	f.intent.TargetConfig = cfg
	safeFP := fingerprintOf(t, f.safe.LeafPEM)
	if err := f.ledger.RecordDeploy("nginx", "target-1", f.intent.ExpectedFingerprint, f.compromised.LeafPEM, []byte("compromised-key")); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.RecordDeploy("nginx", "target-1", safeFP, f.safe.LeafPEM, []byte("safe-key")); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, cert, f.safe.LeafPEM)
	writeFixtureFile(t, key, []byte("safe-key"))

	got := executePurge(f.profile, f.intent, f.ledger, nil)
	if got.State != PurgeDifferentLeaf || !got.LedgerWiped {
		t.Fatalf("report=%+v, want different_leaf with the ledger wiped", got)
	}
	err := f.ledger.Restore("nginx", "target-1", f.intent.ExpectedFingerprint, func([]byte, []byte) (bool, error) {
		t.Fatal("the compromised predecessor must not be restorable")
		return false, nil
	})
	if !errors.Is(err, ErrHostRollbackPredecessorMissing) {
		t.Fatalf("restore of the compromised predecessor = %v", err)
	}
	restored := false
	if err := f.ledger.Restore("nginx", "target-1", safeFP, func(_, keyPEM []byte) (bool, error) {
		restored = string(keyPEM) == "safe-key"
		return true, nil
	}); err != nil || !restored {
		t.Fatalf("the installed successor must stay restorable: %v restored=%v", err, restored)
	}
}

// C0264: a key file left beside a missing certificate is scrubbed, and a key
// whose certificate still exists is left alone.
func TestC0264PurgeScrubsAnOrphanedKeyFile(t *testing.T) {
	f := newPurgeFixture(t, "nginx", nil)
	cert := filepath.Join(f.root, "tls", "server.crt")
	key := filepath.Join(f.root, "tls", "server.key")
	cfg, _ := json.Marshal(map[string]string{"cert_path": cert, "key_path": key})
	f.intent.TargetConfig = cfg
	writeFixtureFile(t, key, []byte("-----BEGIN PRIVATE KEY-----\ncompromised\n-----END PRIVATE KEY-----\n"))

	got := executePurge(f.profile, f.intent, f.ledger, nil)
	if got.State != PurgeAbsent {
		t.Fatalf("report=%+v, want absent", got)
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned key file survived the purge: %v", err)
	}
	if err := ValidatePurgeReport(f.intent, got, got.Digest()); err != nil {
		t.Fatal(err)
	}
}

// A certificate file whose key file is gone still holds the compromised leaf: it is removed,
// and the report never says that there was nothing.
func TestC0264PurgeRemovesACompromisedCertificateWhoseKeyIsGone(t *testing.T) {
	f := newPurgeFixture(t, "nginx", nil)
	cert := filepath.Join(f.root, "tls", "server.crt")
	key := filepath.Join(f.root, "tls", "server.key")
	cfg, _ := json.Marshal(map[string]string{"cert_path": cert, "key_path": key})
	f.intent.TargetConfig = cfg
	writeFixtureFile(t, cert, f.compromised.LeafPEM)
	got := executePurge(f.profile, f.intent, f.ledger, nil)
	if got.State != PurgeRemoved {
		t.Fatalf("report=%+v", got)
	}
	if _, err := os.Stat(cert); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the compromised certificate is still there: %v", err)
	}
	if err := ValidatePurgeReport(f.intent, got, got.Digest()); err != nil {
		t.Fatal(err)
	}
}
