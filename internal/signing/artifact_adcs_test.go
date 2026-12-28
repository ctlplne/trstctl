// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// The signer signs only the evidence kinds it names, so the forest migration's
// evidence has to be one of them.
func TestSignerNamesTheForestMigrationEvidenceKind(t *testing.T) {
	for _, kind := range []string{jose.ArtifactADCSForestsEvidence, jose.ArtifactEstateEvidence} {
		if !auditEvidenceKinds[kind] {
			t.Fatalf("the signer refuses %s", kind)
		}
	}
}
