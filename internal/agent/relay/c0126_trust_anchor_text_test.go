// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

// C0126: a trust anchor's bytes come from whoever started the migration. The
// host writes a certificate, never text placed around one: an anchor wrapped
// in a configuration or script is refused and no file appears.
func TestTrustInstallRefusesTextAroundTheCertificateC0126(t *testing.T) {
	root := t.TempDir()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "C0126 root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clean := crypto.EncodeCertificatePEM(der)
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root}}
	withHeader := strings.Replace(string(clean), "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nlua-load: /tmp/x.lua\n\n", 1)
	for name, body := range map[string]string{
		"text before": "global\n  lua-load /lab/tls/a.pem\n" + string(clean),
		"text after":  string(clean) + "]] os.execute('id')\n",
		"pem header":  withHeader,
		"two blocks":  string(clean) + string(clean),
	} {
		path := filepath.Join(root, strings.ReplaceAll(name, " ", "-")+".pem")
		_, err := ExecuteTrustDistribution(context.Background(), profile, TrustDistributionIntent{
			RunID: "run", WaveID: "w", IdentityID: "leaf", Operation: TrustInstall,
			AnchorPath: path, AnchorPEM: []byte(body), AnchorFingerprint: crypto.SHA256Hex(der),
		})
		if err == nil {
			t.Fatalf("%s: the anchor was installed", name)
		}
		if _, statErr := os.Stat(path); statErr == nil {
			t.Fatalf("%s: a file was written for a refused anchor", name)
		}
	}

	// A certificate laid out differently (CRLF) is the same certificate: the
	// file holds its canonical encoding, and the removal that names the same
	// bytes takes it away.
	crlf := []byte(strings.ReplaceAll(string(clean), "\n", "\r\n"))
	path := filepath.Join(root, "crlf.pem")
	intent := TrustDistributionIntent{RunID: "run", WaveID: "w", IdentityID: "leaf", Operation: TrustInstall,
		AnchorPath: path, AnchorPEM: crlf, AnchorFingerprint: crypto.SHA256Hex(der)}
	if _, err := ExecuteTrustDistribution(context.Background(), profile, intent); err != nil {
		t.Fatalf("install CRLF anchor: %v", err)
	}
	got, err := os.ReadFile(path) // #nosec G304 -- inside this test's TempDir (CWE-22).
	if err != nil || string(got) != string(clean) {
		t.Fatalf("installed bytes are not the canonical certificate: %q %v", got, err)
	}
	if _, err := ExecuteTrustDistribution(context.Background(), profile, intent); err != nil {
		t.Fatalf("repeat install: %v", err)
	}
	intent.Operation = TrustRemove
	if _, err := ExecuteTrustDistribution(context.Background(), profile, intent); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the anchor stayed after removal")
	}

	// An anchor an earlier agent wrote byte for byte is still removable.
	if err := os.WriteFile(path, crlf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteTrustDistribution(context.Background(), profile, intent); err != nil {
		t.Fatalf("remove an anchor written before the change: %v", err)
	}
}
