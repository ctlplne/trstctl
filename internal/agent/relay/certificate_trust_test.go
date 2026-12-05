// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
)

// A host profile may pin the CA roots the host trusts and the names it
// accepts. The agent then installs only a delivered certificate that chains to
// a pinned root and names nothing else, so whoever runs the control plane
// cannot place another party's certificate on the host.
func TestHostCertificateTrustRefusesWhatTheHostDidNotPin(t *testing.T) {
	command, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1) on this host")
	}
	dir := t.TempDir()
	cert, key, chain, fingerprint := hostServerCredentialWithChain(t, "app-1.example.test")
	otherCert, otherKey, otherChain, otherFingerprint := hostServerCredentialWithChain(t, "app-1.example.test")
	rootsFile := filepath.Join(dir, "pinned-roots.pem")
	if err := os.WriteFile(rootsFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "haproxy.cfg")
	load := func(trust map[string]any) (connector.LocalOpsConfig, error) {
		raw, err := json.Marshal(map[string]any{"allowed_roots": []string{dir}, "certificate_trust": trust,
			"actions": []map[string]any{{"logical_name": "haproxy", "logical_args": []string{"-c", "-f", config}, "command": command, "pass_args": true}}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "profile.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return relay.LoadHostProfile(path)
	}

	for name, tc := range map[string]struct {
		trust map[string]any
		want  string
	}{
		"a relative roots path": {map[string]any{"pinned_roots_file": "pinned-roots.pem", "allowed_dns_names": []string{"app-1.example.test"}}, "absolute path"},
		"a missing roots file":  {map[string]any{"pinned_roots_file": filepath.Join(dir, "absent.pem"), "allowed_dns_names": []string{"app-1.example.test"}}, "pinned roots"},
		"no allowed names":      {map[string]any{"pinned_roots_file": rootsFile}, "allows no"},
		"a leaf as a root":      {map[string]any{"pinned_roots_file": writeFile(t, dir, "leaf.pem", cert), "allowed_dns_names": []string{"app-1.example.test"}}, "not a CA"},
	} {
		if _, err := load(tc.trust); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want a refusal naming %q", name, err, tc.want)
		}
	}

	deploy := func(profile connector.LocalOpsConfig, cert, key, chain []byte, fingerprint, crtName string) (string, error) {
		crtPath := filepath.Join(dir, crtName)
		target, err := json.Marshal(map[string]string{"crt_path": crtPath, "config_path": config})
		if err != nil {
			t.Fatal(err)
		}
		_, err = relay.ExecuteOnHost(context.Background(), profile,
			relay.DeployIntent{Connector: "haproxy", Target: "host", TargetConfig: target, Fingerprint: fingerprint},
			relay.Material{"credential.cert_pem": cert, "credential.key_pem": key, "credential.chain_pem": chain})
		return crtPath, err
	}
	refused := func(name string, profile connector.LocalOpsConfig, cert, key, chain []byte, fingerprint string) {
		t.Helper()
		path, err := deploy(profile, cert, key, chain, fingerprint, name+".pem")
		if err == nil || !strings.Contains(err.Error(), "certificate_trust") {
			t.Fatalf("%s: err = %v, want a certificate_trust refusal", name, err)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("%s: a refused certificate was written: %v", name, statErr)
		}
	}

	pinned, err := load(map[string]any{"pinned_roots_file": rootsFile, "allowed_dns_names": []string{"app-1.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	// Same name, same shape, issued by a CA this host never pinned.
	refused("another-ca", pinned, otherCert, otherKey, otherChain, otherFingerprint)

	otherName, err := load(map[string]any{"pinned_roots_file": rootsFile, "allowed_dns_names": []string{"*.payments.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	refused("unlisted-name", otherName, cert, key, chain, fingerprint)

	// A certificate from the pinned root for an allowed name passes the host's
	// rule and reaches the connector. This profile approves no reload command,
	// so the connector stops there; the refusal is no longer the trust rule's.
	if _, err := deploy(pinned, cert, key, chain, fingerprint, "accepted.pem"); err == nil ||
		strings.Contains(err.Error(), "certificate_trust") || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("a certificate from the pinned root for an allowed name did not reach the connector: %v", err)
	}
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
