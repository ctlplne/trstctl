// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestAgentSigningReceiptRequiresOriginalIssuanceEvent(t *testing.T) {
	const tenant = "a2440000-0000-4000-8000-000000000001"
	material := store.Certificate{
		Fingerprint:            strings.Repeat("a", 64),
		EnrollmentProtocol:     "agent",
		IssuanceIdempotencyKey: store.AgentCSRLegacyKey(42, 1, strings.Repeat("b", 64)),
	}
	original := events.Event{TenantID: tenant, Type: EventCertificateRecorded,
		ID: LifecycleCertificateEventID(tenant, material.Fingerprint, material.IssuanceIdempotencyKey)}
	if !agentSigningReceipt(original, material) {
		t.Fatal("original agent recording lost its receipt")
	}
	for _, tc := range []struct {
		name   string
		change func(*events.Event, *store.Certificate)
	}{
		{"observation", func(_ *events.Event, c *store.Certificate) { c.ObservationOnly = true }},
		{"import", func(_ *events.Event, c *store.Certificate) { c.EnrollmentProtocol = "import" }},
		{"different leaf", func(_ *events.Event, c *store.Certificate) { c.Fingerprint = strings.Repeat("c", 64) }},
		{"other job", func(_ *events.Event, c *store.Certificate) {
			c.IssuanceIdempotencyKey = store.AgentCSRLegacyKey(420, 1, strings.Repeat("b", 64))
		}},
		{"different tenant", func(e *events.Event, _ *store.Certificate) { e.TenantID = "a2440000-0000-4000-8000-000000000002" }},
		{"unrelated event", func(e *events.Event, _ *store.Certificate) { e.ID = "other-recording" }},
		{"missing job", func(e *events.Event, c *store.Certificate) {
			c.IssuanceIdempotencyKey = "agentcsr:"
			e.ID = LifecycleCertificateEventID(tenant, c.Fingerprint, c.IssuanceIdempotencyKey)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event, candidate := original, material
			tc.change(&event, &candidate)
			if agentSigningReceipt(event, candidate) {
				t.Fatal("unrelated material was counted as this signing event")
			}
		})
	}
}
