// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestC0368ReplacementLineageAttributesAreReserved proves POST /identities
// refuses the lineage keys only the reviewed replacement flow may write.
func TestC0368ReplacementLineageAttributesAreReserved(t *testing.T) {
	for _, key := range []string{"endpoint_replaces_identity_id", "endpoint_original_version", "endpoint_original_sha256", "endpoint_preview_sha256"} {
		raw, _ := json.Marshal(map[string]string{key: "x"})
		err := validateIdentityRequest(identityRequest{Kind: "api_key", Name: "svc", Attributes: raw})
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusUnprocessableEntity {
			t.Fatalf("%s = %v, want 422", key, err)
		}
	}
}
