// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"errors"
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
