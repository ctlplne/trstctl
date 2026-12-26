// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// A refusal of the certificate that a trust job carries says what was wrong with
// it, and that nothing was written.
func TestTrustRefusalNamesWhatIsWrongWithTheCertificate(t *testing.T) {
	ca := func() ([]byte, string) {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		made, err := crypto.SelfSignedHierarchyCA(key, crypto.HierarchyCAProfile{CommonName: "trust refusal", TTL: 3600e9})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(made.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		return made.CertificatePEM, info.SHA256Fingerprint
	}
	one, fingerprint := ca()
	other, _ := ca()
	dir := t.TempDir()
	profile := connector.LocalOpsConfig{AllowedRoots: []string{dir}}
	for want, anchor := range map[string][]byte{
		transport.TrustAnchorNotOne:   append(append([]byte{}, one...), other...),
		transport.TrustAnchorNotNamed: other,
	} {
		intent := TrustDistributionIntent{RunID: "r", WaveID: "w", IdentityID: "i", Operation: TrustInstall,
			AnchorPath: filepath.Join(dir, "root.pem"), AnchorPEM: anchor, AnchorFingerprint: fingerprint}
		_, err := ExecuteTrustDistribution(context.Background(), profile, intent)
		if err == nil || trustFailure(profile, err) != want {
			t.Fatalf("refusal = %v, want %q", err, want)
		}
		if cause, unchanged := transport.TrustFileCause(want); cause != want || !unchanged {
			t.Fatalf("the control plane does not show %q", want)
		}
	}
}
