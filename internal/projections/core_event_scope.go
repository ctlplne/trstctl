// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
)

// OrdinaryCoreEvent identifies the tenant-scoped core events whose read model
// can be staged before publication and confined to one tenant during replay.
// Key custody, tenant lifecycle, and audit authority use separate admission.
func OrdinaryCoreEvent(event events.Event) bool {
	return tenantCoreProjectionCandidate(event) && !events.SealedBearingEvent(event)
}

// ProtectedCoreEvent identifies sealed tenant events whose core read model can
// be staged before publication with a keyed exact-event receipt.
func ProtectedCoreEvent(event events.Event) bool {
	return tenantCoreProjectionCandidate(event) && events.SealedBearingEvent(event)
}

func tenantCoreProjectionCandidate(event events.Event) bool {
	if _, err := uuid.Parse(event.TenantID); err != nil {
		return false
	}
	return CoreEventTypeKnown(event.Type) &&
		!events.RequiresExclusiveKeyStateAdmission(event.Type) &&
		event.Type != audit.EventTypeArchived &&
		// A quarantine resolution has no tenant rows and must be admissible
		// while its tenant is quarantined; admission checks it separately.
		event.Type != EventProjectionTenantQuarantineResolved &&
		event.Type != EventTenantRegistered &&
		event.Type != EventTenantOffboarded &&
		event.Type != EventTenantEventProtectionRequested &&
		event.Type != EventTenantEventProtectionActivated &&
		event.Type != EventTenantEventProtectionHoldsCleared &&
		event.Type != EventTenantEventProtectionDestroyed
}

// OrdinaryExtensionCandidate identifies tenant events that have no core
// projection in this binary. Attached transactional extensions can validate
// them before append, while a later binary remains free to replay their core
// read model because admission records no core projection receipt.
func OrdinaryExtensionCandidate(event events.Event) bool {
	if _, err := uuid.Parse(event.TenantID); err != nil {
		return false
	}
	return !CoreEventTypeKnown(event.Type) &&
		!events.SealedBearingEvent(event) &&
		!events.RequiresExclusiveKeyStateAdmission(event.Type) &&
		event.Type != audit.EventTypeArchived
}
