// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestN0101CodeSigningRefusesControlCharacterLabels proves a control character
// in key_id or artifact_type is a request error, not an unappendable audit event.
func TestN0101CodeSigningRefusesControlCharacterLabels(t *testing.T) {
	digest := make([]byte, 32)
	for name, req := range map[string]CodeSigningRequest{
		"artifact_type bell": {KeyID: "release", ArtifactType: "blob\a", Digest: digest},
		"key_id delete":      {KeyID: "release\x7f", ArtifactType: "blob", Digest: digest},
		"key_id too long":    {KeyID: strings.Repeat("k", 513), ArtifactType: "blob", Digest: digest},
	} {
		err := validateCodeSigningRequest(req)
		ae, ok := err.(*apiError)
		if !ok || ae.status != http.StatusBadRequest {
			t.Fatalf("%s: err = %v, want a 400", name, err)
		}
	}
	if err := validateCodeSigningRequest(CodeSigningRequest{KeyID: "release-key", ArtifactType: "pkcs11:CKM_ECDSA_SHA256", Digest: digest}); err != nil {
		t.Fatalf("an ordinary label was refused: %v", err)
	}
	keyless := CodeSigningKeylessRequest{ArtifactType: "blob\x01", Digest: digest, IdentityMethod: "oidc", IdentityPayload: []byte("x")}
	if err := validateCodeSigningKeylessRequest(keyless); err == nil {
		t.Fatal("keyless artifact_type with a control character was accepted")
	}
}
