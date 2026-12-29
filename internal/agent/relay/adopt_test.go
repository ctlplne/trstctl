// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

// A45: before this agent's first deploy to a host target, the pair the host
// already serves is read; after the deploy it becomes the retained predecessor
// a rollback can restore. A second deploy, a ledger that already has state, or
// an installed leaf equal to the one being deployed adopts nothing.
func TestFirstHostDeployAdoptsTheInstalledPredecessor(t *testing.T) {
	root := t.TempDir()
	installed := newAdoptionFixture(t, "adopt.example.test")
	successor := newAdoptionFixture(t, "successor.example.test")
	ledger, err := NewHostRollbackStore(filepath.Join(root, "ledger"), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(root, "tls", "server.crt")
	key := filepath.Join(root, "tls", "server.key")
	if err := os.MkdirAll(filepath.Dir(cert), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, installed.leaf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, installed.key, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := connector.LocalOpsConfig{AllowedRoots: []string{filepath.Join(root, "tls")}}
	config, _ := json.Marshal(map[string]string{"cert_path": cert, "key_path": key})
	installedFP := fingerprintOf(t, installed.leaf)
	successorFP := fingerprintOf(t, successor.leaf)
	intent := DeployIntent{Connector: "nginx", Target: "web", TargetID: "target-1", Fingerprint: successorFP, TargetConfig: config}

	// Same leaf as the one being deployed: nothing to adopt.
	same := readAdoptablePredecessor(t.Context(), profile, ledger, true, DeployIntent{Connector: "nginx", TargetID: "target-1", Fingerprint: installedFP, TargetConfig: config})
	if same.ok {
		t.Fatal("the leaf being deployed must not be adopted as its own predecessor")
	}
	// Not a host job, or no ledger: nothing is read.
	if readAdoptablePredecessor(t.Context(), profile, ledger, false, intent).ok || readAdoptablePredecessor(t.Context(), profile, nil, true, intent).ok {
		t.Fatal("adoption must only run for host jobs with a ledger")
	}

	adopted := readAdoptablePredecessor(t.Context(), profile, ledger, true, intent)
	defer adopted.wipe()
	if !adopted.ok || adopted.fingerprint != installedFP || !bytes.Equal(adopted.keyPEM, installed.key) || !bytes.Equal(adopted.leafPEM, installed.leaf) {
		t.Fatal("adoption must retain the exact installed pair and leaf fingerprint")
	}
	// Exercise the separate store operation too. Deploy and renewal callers
	// use the atomic write covered in the restart test.
	if err := ledger.RecordDeploy("nginx", "target-1", successorFP, successor.leaf, successor.key); err != nil {
		t.Fatal(err)
	}
	if err := ledger.AdoptPredecessor("nginx", "target-1", adopted.fingerprint, adopted.certPEM, adopted.keyPEM); err != nil {
		t.Fatal(err)
	}
	adopted.wipe()
	restored := false
	if err := ledger.Restore("nginx", "target-1", installedFP, func(certPEM, keyPEM []byte) (bool, error) {
		restored = bytes.Equal(keyPEM, installed.key) && bytes.Equal(certPEM, installed.leaf)
		return true, nil
	}); err != nil || !restored {
		t.Fatalf("restore of the adopted predecessor = %v restored=%t", err, restored)
	}

	// With state present, a later deploy reads nothing, and adoption never
	// displaces a predecessor the agent already retains.
	if readAdoptablePredecessor(t.Context(), profile, ledger, true, intent).ok {
		t.Fatal("a target with ledger state must not re-adopt from disk")
	}
	if err := ledger.AdoptPredecessor("nginx", "target-1", "ab", []byte("x"), []byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Restore("nginx", "target-1", "ab", func([]byte, []byte) (bool, error) { return false, nil }); err == nil {
		t.Fatal("adoption displaced a retained predecessor")
	}
}
