// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

func TestIdentityCreateRequiresRoutingAuthority(t *testing.T) {
	for _, key := range []string{
		"deployment_target_id", "deployment_target", "deployment_connector",
		"deployment_route", "deployment_location", "connector", "connector_name",
		"target", "issuing_authority_id", "issuing_authority_source",
		"endpoint_preview_sha256", "endpoint_replaces_identity_id",
		"endpoint_original_version", "renewal_paused",
	} {
		t.Run(key, func(t *testing.T) {
			attrs, err := json.Marshal(map[string]any{key: "", "environment": "production"})
			if err != nil {
				t.Fatal(err)
			}
			routing, err := identityCreateRequiresRoutingAuthority(attrs)
			if err != nil || !routing {
				t.Fatalf("routing authority required = %t, err = %v", routing, err)
			}
		})
	}
	for _, raw := range []string{`{}`, `null`, `{"environment":"production","profile_name":"web"}`} {
		routing, err := identityCreateRequiresRoutingAuthority(json.RawMessage(raw))
		if err != nil || routing {
			t.Fatalf("ordinary metadata %s requires routing authority = %t, err = %v", raw, routing, err)
		}
	}
}

func TestIdentityRequestReservesObservedStateAuthority(t *testing.T) {
	for _, raw := range []string{
		`{"observed_state_inputs":[]}`,
		`{"observed_state_inputs":[{"authority_id":"unrelated"}]}`,
	} {
		if err := validateIdentityRequest(identityRequest{Kind: "x509_certificate", Attributes: json.RawMessage(raw)}); err == nil {
			t.Fatalf("identity attributes accepted a reserved authority field: %s", raw)
		}
	}
	if err := validateIdentityRequest(identityRequest{Kind: "x509_certificate", Attributes: json.RawMessage(`{"environment":"production"}`)}); err != nil {
		t.Fatalf("ordinary identity metadata rejected: %v", err)
	}
}
