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
// be validated in a savepoint before publication without staging a digest of
// protected event data.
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
