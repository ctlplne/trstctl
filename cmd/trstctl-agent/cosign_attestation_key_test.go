// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// N0071: the served co-sign agent starts only with the isolated signer's
// successor-attestation public key pinned, and only a P-384 key.
func TestN0071WorkloadCoSignRequiresThePinnedSignerAttestationKey(t *testing.T) {
	authority, stateDir := testCoSignApprovalF261(t)
	good, _ := testCoSignAttestationF261(t)
	base := workloadCoSignConfig{
		Listen:          "unix:" + filepath.Join(t.TempDir(), "cosign.sock"),
		DeploymentScope: "spiffe://d", IdentityID: "spiffe://d/app", TenantID: "tenant-a",
		PredecessorKeyPath: "missing-key.pem", ApprovalAuthorityFile: authority, ApprovalStateDir: stateDir, PeerUID: -1,
	}
	wrongCurve, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	wrongCurvePath := filepath.Join(t.TempDir(), "p256.pem")
	if err := os.WriteFile(wrongCurvePath, crypto.MarshalPublicKeyPEM(wrongCurve.Public().DER), 0o600); err != nil {
		t.Fatal(err)
	}
	notPEM := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(notPEM, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ file, want string }{
		"not set":         {"", "--workload-cosign-signer-attestation-key is required"},
		"missing file":    {filepath.Join(t.TempDir(), "absent.pem"), "read signer attestation key"},
		"not a PEM key":   {notPEM, "parse signer attestation key"},
		"wrong algorithm": {wrongCurvePath, "must be"},
	} {
		cfg := base
		cfg.SignerAttestationFile = tc.file
		err := runWorkloadCoSign(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
	// With the right key the start gets past the pin and fails later, at the
	// (deliberately missing) predecessor key.
	cfg := base
	cfg.SignerAttestationFile = good
	if err := runWorkloadCoSign(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "predecessor key") {
		t.Fatalf("pinned start: got %v, want a failure at the predecessor key", err)
	}
}
