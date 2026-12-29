// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// A relying client has the root only. The intermediate must survive a restart
// and rollback even though the receipt carries only the public leaf.
type adoptionFixture struct {
	leaf, chain, key []byte
	fp               string
}

func newAdoptionFixture(t *testing.T, name string) adoptionFixture {
	t.Helper()
	rootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer rootKey.Destroy()
	root, err := crypto.SelfSignedHierarchyCA(rootKey, crypto.HierarchyCAProfile{CommonName: "rollback test root", MaxPathLen: 1, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer issuerKey.Destroy()
	issuer, err := crypto.SignIntermediateHierarchyCA(root.CertificateDER, rootKey, issuerKey.Public(), crypto.HierarchyCAProfile{CommonName: "rollback test intermediate", TTL: 12 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	subject, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	defer subject.Destroy()
	der, err := crypto.SignLeafFromCSR(issuer.CertificateDER, issuerKey, subject.CSRDER, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := subject.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(key) })
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain := append(bytes.Clone(leaf), issuer.CertificatePEM...)
	return adoptionFixture{leaf: leaf, chain: chain, key: key, fp: fingerprintOf(t, leaf)}
}

func installedForAdoption(t *testing.T, cert, key []byte, successor string) (*HostRollbackStore, *adoptablePredecessor, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "rollback")
	ledger, err := NewHostRollbackStore(dir, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(root, "site.pem"), filepath.Join(root, "site.key")
	if err := os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]string{"cert_path": certPath, "key_path": keyPath})
	if err != nil {
		t.Fatal(err)
	}
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root}}
	intent := DeployIntent{Connector: "nginx", TargetID: "target-a", Target: "test-site", Fingerprint: successor, TargetConfig: config}
	prior := readAdoptablePredecessor(t.Context(), profile, ledger, true, intent)
	t.Cleanup(prior.wipe)
	return ledger, prior, dir
}

func TestHostAdoptionRestoresTheIntermediateAndMatchingKey(t *testing.T) {
	old := newAdoptionFixture(t, "service.example.test")
	next := newAdoptionFixture(t, "service.example.test")
	ledger, prior, dir := installedForAdoption(t, old.chain, old.key, next.fp)
	if !prior.ok || prior.fingerprint != old.fp {
		t.Fatal("valid installed predecessor was not recognized")
	}
	if err := ledger.RecordDeploy("nginx", "target-a", next.fp, next.chain, next.key); err != nil {
		t.Fatal(err)
	}
	if err := ledger.AdoptPredecessor("nginx", "target-a", prior.fingerprint, prior.certPEM, prior.keyPEM); err != nil {
		t.Fatal(err)
	}
	prior.wipe()
	reopened, err := NewHostRollbackStore(dir, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if err := reopened.Restore("nginx", "target-a", old.fp, func(cert, key []byte) (bool, error) {
		called = true
		if !bytes.Equal(cert, old.chain) {
			t.Error("rollback lost the installed leaf-first chain")
		}
		if !bytes.Equal(key, old.key) || crypto.VerifyCertKeyMatchPEM(cert, key) != nil {
			t.Error("rollback lost the original matching key")
		}
		return true, nil
	}); err != nil || !called {
		t.Fatalf("rollback called=%t error=%v", called, err)
	}
}

func TestHostAdoptionRejectsUnusablePredecessors(t *testing.T) {
	old := newAdoptionFixture(t, "service.example.test")
	other := newAdoptionFixture(t, "service.example.test")
	wrongChain := append(bytes.Clone(old.leaf), other.chain[len(other.leaf):]...)
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"different key", old.chain, other.key},
		{"placeholder key", old.leaf, []byte("installed-key")},
		{"unrelated intermediate", wrongChain, old.key},
		{"unexpected trailing data", append(bytes.Clone(old.chain), []byte("not part of a chain")...), old.key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger, prior, _ := installedForAdoption(t, tc.cert, tc.key, other.fp)
			if prior.ok || len(prior.keyPEM) != 0 {
				t.Error("an unusable predecessor was eligible for a rollback receipt")
			}
			if err := ledger.RecordDeploy("nginx", "target-a", other.fp, other.chain, other.key); err != nil {
				t.Fatal(err)
			}
			if err := ledger.AdoptPredecessor("nginx", "target-a", old.fp, tc.cert, tc.key); err == nil {
				t.Error("the rollback ledger accepted an unusable predecessor")
			}
			if err := ledger.Restore("nginx", "target-a", old.fp, func([]byte, []byte) (bool, error) {
				t.Error("invalid predecessor reached the installation callback")
				return false, nil
			}); err == nil {
				t.Error("unusable predecessor offered for restoration")
			}
		})
	}
}

func TestHostAdoptionReceiptRequiresDurableFirstDeploy(t *testing.T) {
	old := newAdoptionFixture(t, "service.example.test")
	next := newAdoptionFixture(t, "service.example.test")
	t.Run("receipt and restoration after restart", func(t *testing.T) {
		ledger, prior, dir := installedForAdoption(t, old.chain, old.key, next.fp)
		if !prior.ok || prior.retained {
			t.Fatal("reading a valid file cannot prove retention")
		}
		if err := ledger.recordHostDeploy("nginx", "target-a", next.fp, next.chain, next.key, prior, Job{}); err != nil {
			t.Fatal(err)
		}
		if !prior.retained || !bytes.Equal(prior.leafPEM, old.leaf) {
			t.Fatal("expected only the retained leaf in the receipt")
		}
		prior.wipe()
		reopened, err := NewHostRollbackStore(dir, "tenant-a")
		if err != nil {
			t.Fatal(err)
		}
		if err := reopened.RecordDeploy("nginx", "target-a", next.fp, next.chain, next.key); err != nil {
			t.Fatal(err)
		}
		restored := false
		if err := reopened.Restore("nginx", "target-a", old.fp, func(cert, key []byte) (bool, error) {
			restored = bytes.Equal(cert, old.chain) && bytes.Equal(key, old.key)
			return restored, nil
		}); err != nil || !restored {
			t.Fatalf("first deploy lost rollback through retry: %v", err)
		}
	})
	t.Run("a concurrent deploy wins", func(t *testing.T) {
		ledger, prior, _ := installedForAdoption(t, old.chain, old.key, next.fp)
		if !prior.ok {
			t.Fatal("missing installed predecessor")
		}
		if err := ledger.RecordDeploy("nginx", "target-a", next.fp, next.chain, next.key); err != nil {
			t.Fatal(err)
		}
		if err := ledger.recordHostDeploy("nginx", "target-a", next.fp, next.chain, next.key, prior, Job{}); err != nil {
			t.Fatal(err)
		}
		if prior.retained {
			t.Fatal("reported a predecessor observed before a different commit")
		}
		if err := ledger.Restore("nginx", "target-a", old.fp, func([]byte, []byte) (bool, error) {
			t.Fatal("a stale observation displaced history")
			return false, nil
		}); err == nil {
			t.Fatal("restored a stale snapshot")
		}
	})
	t.Run("failed save offers no receipt", func(t *testing.T) {
		ledger, prior, dir := installedForAdoption(t, old.chain, old.key, next.fp)
		if !prior.ok {
			t.Fatal("missing installed predecessor")
		}
		// Move only this test's empty ledger, including the sealing key.
		if err := os.Rename(dir, dir+"-offline"); err != nil {
			t.Fatal(err)
		}
		if err := ledger.recordHostDeploy("nginx", "target-a", next.fp, next.chain, next.key, prior, Job{}); err == nil || prior.retained {
			t.Fatal("failed ledger write cannot support a receipt")
		}
	})
	t.Run("wrong fingerprint", func(t *testing.T) {
		ledger, _, _ := installedForAdoption(t, old.chain, old.key, next.fp)
		if err := ledger.RecordDeploy("nginx", "target-a", next.fp, next.chain, next.key); err != nil {
			t.Fatal(err)
		}
		if err := ledger.AdoptPredecessor("nginx", "target-a", fingerprintOf(t, old.chain[len(old.leaf):]), old.chain, old.key); err == nil {
			t.Fatal("ledger accepted another certificate's fingerprint")
		}
	})
}

func TestHostAdoptionReceiptIsBoundToTheJobAndPredecessor(t *testing.T) {
	old := newAdoptionFixture(t, "service.example.test")
	next := newAdoptionFixture(t, "service.example.test")
	first := Job{JobID: 71, Kind: "connector.deploy", Attempt: 1, Payload: []byte("job-data")}
	for _, name := range []string{"retry", "changed ID", "changed payload", "changed kind", "missing predecessor"} {
		t.Run(name, func(t *testing.T) {
			ledger, prior, dir := installedForAdoption(t, old.chain, old.key, next.fp)
			if err := ledger.recordHostDeploy("nginx", "target-a", next.fp, next.chain, next.key, prior, first); err != nil || !prior.retained {
				t.Fatalf("missing durable first receipt: %v", err)
			}
			prior.wipe()
			reopened, err := NewHostRollbackStore(dir, "tenant-a")
			if err != nil {
				t.Fatal(err)
			}
			retry := first
			retry.Attempt++
			switch name {
			case "changed ID":
				retry.JobID++
			case "changed payload":
				retry.Payload = []byte("different-job-data")
			case "changed kind":
				retry.Kind = "endpoint.renew"
			case "missing predecessor":
				if purged, err := reopened.PurgeFingerprint("nginx", "target-a", old.fp); err != nil || !purged {
					t.Fatalf("expected prior fingerprint purge, got %t, %v", purged, err)
				}
			}
			got := &adoptablePredecessor{}
			defer got.wipe()
			if err := reopened.recordHostDeploy("nginx", "target-a", next.fp, next.chain, next.key, got, retry); err != nil {
				t.Fatal(err)
			}
			if name == "retry" {
				if !got.retained || got.fingerprint != old.fp || !bytes.Equal(got.leafPEM, old.leaf) {
					t.Fatal("lost exact predecessor evidence")
				}
			} else if got.retained || len(got.leafPEM) != 0 || got.fingerprint != "" {
				t.Fatal("unrelated request received predecessor evidence")
			}
			if len(got.keyPEM) > 0 || got.key != nil {
				t.Fatal("replaying a receipt must not load the private key into the receipt")
			}
		})
	}
}
