// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestOwnershipReadyRecoveryHasNoExternalEffect(t *testing.T) {
	event := events.Event{Type: EventIdentityRenewalRecovered, SchemaVersion: LifecycleOwnershipReadinessEventSchemaVersion}
	for _, tc := range []struct {
		name   string
		change func(*identityTransition)
	}{
		{"valid", func(*identityTransition) {}},
		{"wrong predecessor state", func(p *identityTransition) { p.From = "revoked" }},
		{"wrong next state", func(p *identityTransition) { p.To = "issued" }},
		{"missing owner authority", func(p *identityTransition) { p.OwnershipReadiness = nil }},
		{"other identity authority", func(p *identityTransition) { p.OwnershipReadiness.IdentityID = "other" }},
		{"invented connector effect", func(p *identityTransition) { p.SideEffect = &identityTransitionEffect{Destination: "connector.deploy"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := identityTransition{IdentityID: "owned", From: "renewal_failed", To: "deployed",
				OwnershipReadiness: &store.OwnershipReadinessEvidence{IdentityID: "owned"}}
			tc.change(&payload)
			err := validateLifecycleApprovalShape(event, payload)
			if (err == nil) != (tc.name == "valid") {
				t.Fatalf("recovery shape error=%v", err)
			}
		})
	}
}

// A certificate that was never in service has no excuse: its first deployment needs a confirmed
// owner record or an exception.
func TestFirstDeploymentCannotClaimALapsedConfirmation(t *testing.T) {
	payload := identityTransition{IdentityID: "owned", From: "issued", To: "deployed", IdempotencyKey: "key",
		SideEffect:         &identityTransitionEffect{Destination: "connector.deploy", IdempotencyKey: lifecycleApprovalOutboxKey("event", "key")},
		OwnershipReadiness: &store.OwnershipReadinessEvidence{IdentityID: "owned", Mode: store.OwnershipReadinessLapsed}}
	event := events.Event{ID: "event", Type: EventIdentityDeployed, SchemaVersion: LifecycleOwnershipReadinessEventSchemaVersion}
	if err := validateLifecycleApprovalShape(event, payload); err == nil {
		t.Fatal("a first deployment was accepted without a confirmed owner record")
	}
	payload.From, event.Type = "renewing", EventIdentityRenewed
	if err := validateLifecycleApprovalShape(event, payload); err != nil {
		t.Fatalf("a renewal with a lapsed confirmation was refused: %v", err)
	}
}
