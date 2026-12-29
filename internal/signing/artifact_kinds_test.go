// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// Every document that one installation signs for another is a kind that the
// signer admits. A kind that is missing here fails only on a running signer.
func TestSignerAdmitsTheKindsThatTravelBetweenInstallations(t *testing.T) {
	for _, kind := range []string{jose.ArtifactEstateShare, jose.ArtifactEstateEvidence, jose.ArtifactPolicyOffer, jose.ArtifactPolicyReport} {
		if !auditEvidenceKinds[kind] {
			t.Errorf("the signer refuses %s", kind)
		}
	}
}
