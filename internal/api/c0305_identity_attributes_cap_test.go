// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestC0305IdentityAttributesAreCapped proves an identity cannot carry an
// attributes object large enough to outgrow the audit archive-signing limit.
func TestC0305IdentityAttributesAreCapped(t *testing.T) {
	big := json.RawMessage(`{"note":"` + strings.Repeat("a", maxIdentityAttributesBytes) + `"}`)
	err := validateIdentityRequest(identityRequest{Kind: "api_key", Name: "svc", Attributes: big})
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize attributes = %v, want 413", err)
	}
	if err := validateIdentityRequest(identityRequest{Kind: "api_key", Name: "svc", Attributes: json.RawMessage(`{"note":"ok"}`)}); err != nil {
		t.Fatalf("small attributes refused: %v", err)
	}
}
