// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

// Before its first delivery to a destination the agent keeps what is installed there, for a
// rollback. The account of the web server owns that folder and points it at the folder of
// payroll for a moment: the agent, which may run as root, keeps payroll's key as the web
// server's predecessor. A rollback of the web server then writes payroll's key into the
// folder of the web server.
func TestTheKeptPredecessorIsNeverAnotherServicesKey(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	web, payroll := filepath.Join(root, "web"), filepath.Join(root, "payroll")
	must(t, os.Mkdir(web, 0o750))
	must(t, os.Mkdir(payroll, 0o700))
	foreign, successor, own := newAdoptionFixture(t, "payroll.example.test"), newAdoptionFixture(t, "web.example.test"), newAdoptionFixture(t, "web.example.test")
	must(t, os.WriteFile(filepath.Join(payroll, "server.crt"), foreign.leaf, 0o600))
	must(t, os.WriteFile(filepath.Join(payroll, "server.key"), foreign.key, 0o600))
	must(t, os.WriteFile(filepath.Join(web, "server.crt"), own.leaf, 0o644)) // #nosec G306 -- a certificate of the test's own (CWE-276)
	must(t, os.WriteFile(filepath.Join(web, "server.key"), own.key, 0o640))  // #nosec G306 -- the mode a service's key commonly has, which the test keeps (CWE-276)
	// The temporary folder can belong to a group that this account cannot give.
	for _, name := range []string{"server.crt", "server.key"} {
		must(t, os.Chown(filepath.Join(web, name), -1, os.Getgid()))
	}
	command, err := filepath.EvalSymlinks("/usr/bin/true")
	must(t, err)
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root},
		Actions: []connector.LocalAction{{LogicalName: "nginx", Command: command, Timeout: 5 * time.Second}}}
	config, _ := json.Marshal(map[string]string{"cert_path": filepath.Join(web, "server.crt"), "key_path": filepath.Join(web, "server.key")})
	ledger, err := NewHostRollbackStore(filepath.Join(root, "ledger"), "tenant-a")
	must(t, err)
	intent := DeployIntent{Connector: "nginx", Target: "web", TargetID: "target-1", Fingerprint: fingerprintOf(t, successor.leaf), TargetConfig: config}

	must(t, os.Rename(web, web+".mine"))
	must(t, os.Symlink(payroll, web))
	kept := readAdoptablePredecessor(t.Context(), profile, ledger, true, intent)
	defer kept.wipe()
	must(t, os.Remove(web))
	must(t, os.Rename(web+".mine", web))
	if !kept.ok {
		t.Log("the agent kept nothing")
		return
	}
	t.Logf("kept as the web server's predecessor: the key of payroll = %t", bytes.Equal(kept.keyPEM, foreign.key))
	if _, err := ExecuteOnHost(t.Context(), profile, intent, Material{"credential.cert_pem": successor.leaf, "credential.key_pem": successor.key}); err != nil {
		t.Fatal(err)
	}
	must(t, ledger.recordHostDeploy("nginx", "target-1", intent.Fingerprint, successor.leaf, successor.key, kept, Job{}))

	// Somebody rolls the web server back, as runRollback does.
	must(t, ledger.Restore("nginx", "target-1", kept.fingerprint, func(certPEM, keyPEM []byte) (bool, error) {
		_, err := ExecuteOnHost(t.Context(), profile, DeployIntent{Connector: "nginx", Target: "web", TargetID: "target-1", Fingerprint: kept.fingerprint, TargetConfig: config},
			Material{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM})
		return err == nil, err
	}))
	installed, err := os.ReadFile(filepath.Join(web, "server.key")) // #nosec G304 -- a file of this test (CWE-22)
	must(t, err)
	info, err := os.Stat(filepath.Join(web, "server.key"))
	must(t, err)
	if bytes.Equal(installed, foreign.key) {
		t.Errorf("the folder of the web server holds the private key of payroll now, with the permissions %#o of the web server's own file", info.Mode().Perm())
	}
}
