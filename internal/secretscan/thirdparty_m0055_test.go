// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type m0055Files struct{ digest []byte }

func (m0055Files) ValidateLocalTarget(string) error { return nil }
func (m0055Files) ReadLocalRegular(context.Context, string, int64) ([]byte, error) {
	return nil, nil
}
func (f m0055Files) HashLocalRegular(context.Context, string, int64) ([]byte, error) {
	return f.digest, nil
}
func (m0055Files) RemoveLocalRegular(string) error { return nil }

// M0055: an artifact whose digest changed after verification is refused.
func TestM0055VerifiedArtifactMustNotChangeDuringTheScan(t *testing.T) {
	evidence := ArtifactSignatureEvidence{Verified: true, artifactDigest: []byte{1, 2, 3}}
	if err := evidence.ConfirmUnchanged(context.Background(), "a", m0055Files{digest: []byte{1, 2, 3}}); err != nil {
		t.Fatalf("an unchanged artifact: %v", err)
	}
	if err := evidence.ConfirmUnchanged(context.Background(), "a", m0055Files{digest: []byte{9, 9, 9}}); !errors.Is(err, ErrArtifactChangedDuringScan) {
		t.Fatalf("a swapped artifact: %v", err)
	}
	if err := (ArtifactSignatureEvidence{}).ConfirmUnchanged(context.Background(), "a", nil); err != nil {
		t.Fatalf("unsigned evidence: %v", err)
	}
}

// M0055: the signature is verified over a private 0700 copy, so content the
// drop location holds afterward (an A-B-A swap included) is never what the
// run scans.
func TestM0055StagedArtifactIsAPrivateCopyOfTheVerifiedBytes(t *testing.T) {
	artifact, sigPath, keyPEM := signedArtifact(t)
	files := servedArtifactFiles(t, artifact)
	cfg := ThirdPartyScanConfig{SignaturePath: sigPath, SignerPublicKeyPEM: keyPEM, RequireSignature: true}
	staged, ev, err := StageVerifiedThirdPartyArtifact(context.Background(), cfg, artifact, files)
	if err != nil || !ev.Verified {
		t.Fatalf("stage: ev=%+v err=%v", ev, err)
	}
	defer staged.Cleanup()
	if staged.Path == artifact || filepath.Base(staged.Path) != filepath.Base(artifact) {
		t.Fatalf("staged path %q must be a copy named like the artifact", staged.Path)
	}
	info, err := os.Stat(filepath.Dir(staged.Path))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("staging directory = %v, %v; want 0700", info, err)
	}
	// Swap the original, as the drop-location writer would: the copy stays.
	if err := os.WriteFile(artifact, []byte("swapped\n"), 0o600); err != nil { // #nosec G703 -- test-owned temp path
		t.Fatal(err)
	}
	got, err := os.ReadFile(staged.Path) // #nosec G304 -- test-owned temp path
	if err != nil || string(got) != "step 1 ok\nstep 2 ok\n" {
		t.Fatalf("staged copy = %q, %v; want the verified bytes", got, err)
	}
	// The same signature does not cover swapped content.
	if s2, _, err := StageVerifiedThirdPartyArtifact(context.Background(), cfg, artifact, files); err == nil {
		s2.Cleanup()
		t.Fatal("swapped content staged under the old signature")
	}
}
