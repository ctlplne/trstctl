// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

// A host profile may pin the CA roots the host trusts and the names it
// accepts. The agent then installs only a delivered certificate that chains to
// a pinned root and names nothing else, so whoever runs the control plane
// cannot place another party's certificate on the host.
func TestHostCertificateTrustRefusesWhatTheHostDidNotPin(t *testing.T) {
	// The resolved regular file: some runners make true(1) a symlink, which
	// a host profile refuses as a command.
	command := trueAction("haproxy", true).Command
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

// A host that pins its tenant's sign approver installs a certificate only
// with a receipt showing that approver approved that exact certificate. The
// pinned root alone is not enough: whoever holds the CA key could sign for an
// allowed name, and this host would still refuse it.
func TestHostCertificateTrustDemandsTheTenantsReceipt(t *testing.T) {
	// The resolved regular file: some runners make true(1) a symlink, which
	// a host profile refuses as a command.
	command := trueAction("haproxy", true).Command
	const tenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"
	dir := t.TempDir()
	cert, key, chain, fingerprint := hostServerCredentialWithChain(t, "app-1.example.test")
	approver, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer approver.Destroy()
	receiptOf := func(signer crypto.DigestSigner, tenantID string) []byte {
		t.Helper()
		digest, err := crypto.CertificateSignedDigest(cert)
		if err != nil {
			t.Fatal(err)
		}
		intent := crypto.SignIntent{KeyHandle: "tenant-ca", Purpose: 1, Hash: crypto.SHA256, Digest: digest}
		approval, err := crypto.SignTenantSignApproval(signer, tenantID, intent, time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := crypto.NewTenantSignReceipt(intent, approval).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}

	config := filepath.Join(dir, "haproxy.cfg")
	load := func(approval map[string]any) (connector.LocalOpsConfig, error) {
		raw, err := json.Marshal(map[string]any{"allowed_roots": []string{dir},
			"certificate_trust": map[string]any{"pinned_roots_file": writeFile(t, dir, "roots.pem", chain),
				"allowed_dns_names": []string{"app-1.example.test"}, "tenant_approval": approval},
			"actions": []map[string]any{{"logical_name": "haproxy", "logical_args": []string{"-c", "-f", config}, "command": command, "pass_args": true}}})
		if err != nil {
			t.Fatal(err)
		}
		return relay.LoadHostProfile(writeFile(t, dir, "profile.json", raw))
	}
	keysFile := writeFile(t, dir, "approver.pub.pem", crypto.MarshalPublicKeyPEM(approver.Public().DER))
	if _, err := load(map[string]any{"tenant_id": "acme", "approver_keys_file": keysFile}); err == nil {
		t.Fatal("a tenant_approval with no tenant UUID was accepted")
	}
	if _, err := load(map[string]any{"tenant_id": tenant, "approver_keys_file": writeFile(t, dir, "not-keys.pem", chain)}); err == nil {
		t.Fatal("a tenant_approval whose key file holds no public key was accepted")
	}
	profile, err := load(map[string]any{"tenant_id": tenant, "approver_keys_file": keysFile})
	if err != nil {
		t.Fatal(err)
	}

	deploy := func(name string, receipt []byte, fetch func(context.Context, []byte) ([]byte, error)) (string, error) {
		crtPath := filepath.Join(dir, name+".pem")
		target, err := json.Marshal(map[string]string{"crt_path": crtPath, "config_path": config})
		if err != nil {
			t.Fatal(err)
		}
		profile.CertificateTrust.FetchReceipt = fetch
		material := relay.Material{"credential.cert_pem": cert, "credential.key_pem": key, "credential.chain_pem": chain}
		if receipt != nil {
			material[relay.MaterialTenantSignReceipt] = receipt
		}
		_, err = relay.ExecuteOnHost(context.Background(), profile,
			relay.DeployIntent{Connector: "haproxy", Target: "host", TargetConfig: target, Fingerprint: fingerprint}, material)
		return crtPath, err
	}
	refused := func(name string, receipt []byte, fetch func(context.Context, []byte) ([]byte, error)) {
		t.Helper()
		path, err := deploy(name, receipt, fetch)
		if err == nil || !strings.Contains(err.Error(), "certificate_trust") {
			t.Fatalf("%s: err = %v, want a certificate_trust refusal", name, err)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("%s: a refused certificate was written: %v", name, statErr)
		}
	}
	accepted := func(name string, receipt []byte, fetch func(context.Context, []byte) ([]byte, error)) {
		t.Helper()
		// This profile approves no reload command, so an accepted certificate
		// stops at the connector, past the trust rule.
		if _, err := deploy(name, receipt, fetch); err == nil || strings.Contains(err.Error(), "certificate_trust") || !strings.Contains(err.Error(), "reload") {
			t.Fatalf("%s: a certificate with the tenant's receipt did not reach the connector: %v", name, err)
		}
	}

	stranger, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Destroy()
	none := func(context.Context, []byte) ([]byte, error) { return nil, nil }

	refused("no-receipt", nil, nil)
	refused("control-plane-has-none", nil, none)
	refused("unpinned-approver", receiptOf(stranger, tenant), nil)
	refused("another-tenant", receiptOf(approver, "0d9b6c1e-58a4-4a6d-b0a7-91b1f0e7c2aa"), nil)
	refused("fetch-fails", nil, func(context.Context, []byte) ([]byte, error) { return nil, errors.New("control plane unreachable") })

	good := receiptOf(approver, tenant)
	accepted("receipt-with-material", good, nil)
	var asked []byte
	accepted("receipt-fetched", nil, func(_ context.Context, leafPEM []byte) ([]byte, error) {
		asked = leafPEM
		return good, nil
	})
	if !bytes.Equal(bytes.TrimSpace(asked), bytes.TrimSpace(cert)) {
		t.Fatal("the host asked for the receipt of a certificate other than the one delivered")
	}
}
