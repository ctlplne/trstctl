// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// A host agent's CSR certificate is recorded under the issuance key
// agentcsr:<job>:<slot>:<digest>, where <job> was the raw outbox row ID: a
// counter of every tenant's outbound work, written into a tenant-readable
// event (C0543, M0067). A new signing uses agentcsr:v2:<ref>:... with the
// tenant's keyed reference, and records its event at
// CertificateAgentCSRRefSchemaVersion. A binary that predates the version
// refuses the event (ErrUnknownSchemaVersion) instead of reading a key it does
// not understand. Keys that are not agent CSR keys are untouched, and an
// event of an earlier version keeps its legacy key for replay.

func init() {
	knownSchemaVersions[EventCertificateRecorded][CertificateAgentCSRRefSchemaVersion] = true
}

// CertificateRecordingSchema is the schema version a certificate.recorded
// event must use given the version it would have without an agent CSR key
// (base) and its issuance key: the reference version when the key is in the
// reference shape, otherwise base.
func CertificateRecordingSchema(base int, issuanceKey string) int {
	if base == CertificateObservationEventSchemaVersion || base == CertificateApprovalEventSchemaVersion {
		return base
	}
	if _, ref := store.AgentCSRKeyShape(issuanceKey); ref {
		return CertificateAgentCSRRefSchemaVersion
	}
	return base
}

// validateCertificateAgentCSRKeySchema enforces the strict shape rule: the
// reference version carries a reference-shaped agent CSR key, and no other
// version does.
func validateCertificateAgentCSRKeySchema(e events.Event, pl CertificateRecorded) error {
	_, ref := store.AgentCSRKeyShape(pl.IssuanceIdempotencyKey)
	if ref != (schemaVersionOf(e) == CertificateAgentCSRRefSchemaVersion) {
		return fmt.Errorf("projections: %s agent CSR key shape does not match schema version %d", e.Type, schemaVersionOf(e))
	}
	return nil
}

// copyCertificateAgentCSRPolicies gives the reference version the privacy
// policy or shape of version 4, whose field set it repeats.
func copyCertificateAgentCSRPolicies[V any](table map[privacyEventPolicyKey]V) {
	if base, ok := table[privacyEventPolicyKey{EventType: EventCertificateRecorded, Version: CertificateValidityEventSchemaVersion}]; ok {
		table[privacyEventPolicyKey{EventType: EventCertificateRecorded, Version: CertificateAgentCSRRefSchemaVersion}] = base
	}
}
