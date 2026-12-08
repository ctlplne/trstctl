// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// certificate.reprotection_cutover names the agent job it verified in its
// receipt ID (C0543, M0067). Schema 1 carries agent-job:<job>:<attempt>:verified;
// CertificateReprotectionCutoverRefSchemaVersion carries
// agent-job:v2:<ref>:<attempt>:verified with the tenant's keyed reference. The
// rule is strict in both directions: an event cannot pick its own shape. A
// binary that predates the version refuses the event (ErrUnknownSchemaVersion).

// CertificateReprotectionCutoverRefSchemaVersion repeats the field set of
// version 1; only the shape of receipt_id differs.
const CertificateReprotectionCutoverRefSchemaVersion = store.CertificateReprotectionCutoverRefSchemaVersion

func init() {
	knownSchemaVersions[EventCertificateReprotectionCutover][CertificateReprotectionCutoverRefSchemaVersion] = true
}

// validateCertificateReprotectionCutoverEvent decodes nothing itself: it checks
// a decoded payload against the event's own schema version.
func validateCertificateReprotectionCutoverEvent(e events.Event, pl CertificateReprotectionCutover) error {
	if err := store.ValidateCertificateReprotectionCutoverAt(e.TenantID, schemaVersionOf(e), pl); err != nil {
		return fmt.Errorf("projections: %s v%d receipt shape: %w", e.Type, schemaVersionOf(e), err)
	}
	return nil
}

// copyCertificateReprotectionCutoverPolicies gives the reference version the
// privacy policy or shape of version 1, whose field set it repeats.
func copyCertificateReprotectionCutoverPolicies[V any](table map[privacyEventPolicyKey]V) {
	if base, ok := table[privacyEventPolicyKey{EventType: EventCertificateReprotectionCutover, Version: 1}]; ok {
		table[privacyEventPolicyKey{EventType: EventCertificateReprotectionCutover, Version: CertificateReprotectionCutoverRefSchemaVersion}] = base
	}
}
