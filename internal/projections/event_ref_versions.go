// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantview"
)

// Event envelope versions for outbox references (C0543, M0067).
//
// Changing what an existing payload field means is a payload-shape change, and
// SCHEMA-001 exists so such a change cannot mis-project silently: a binary that
// does not know a version rejects the event (ErrUnknownSchemaVersion) instead
// of decoding it. Every event type below names its outbox row by the tenant's
// keyed reference from this version on; earlier versions carry the raw row ID.
// A binary from before this change therefore stops on the first new-shape event
// of a family, where it would otherwise read the reference as a row ID that
// matches nothing and write a receipt unlinked from its row.
//
// The rule is strict in both directions (OutboxRowAt): a payload at or above
// the reference version must carry a reference, a payload below it must carry a
// raw ID. An event cannot pick its own interpretation.
//
// The event IDs that evidenceID derives (internal/server) changed with this
// version too: IDs of events written at these versions derive from the
// reference ("/v2"), IDs of earlier events from the raw row ID. The two
// schemes are tied by version, and a writer that is handed a retained event of
// the earlier scheme keeps its ID (legacyEvidenceID).
const (
	// ConnectorDeliveryRefSchemaVersion follows ConnectorReceiverCompletionSchemaVersion (2).
	// Version 3 carries the reference and allows, but does not require, a
	// receiver attempt ID.
	ConnectorDeliveryRefSchemaVersion = 3
	// NotificationDeliveryRefSchemaVersion follows NotificationDeliveryRoutingSchemaVersion (2).
	// Version 3 carries the reference and allows, but does not require, routing evidence.
	NotificationDeliveryRefSchemaVersion = 3

	LifecycleRotationRefSchemaVersion              = 2
	NotificationReadRefSchemaVersion               = 2
	RemediationPlaybookRunRefSchemaVersion         = 2
	PQCPilotWaveDispatchedRefSchemaVersion         = 2
	KeyCompromiseCAEffectCompletedRefSchemaVersion = 2
	KeyCompromiseEffectRetriedRefSchemaVersion     = 2
	OutboxReconciliationConflictRefSchemaVersion   = 2
	SecretSyncReceiverSettledRefSchemaVersion      = 2
	FirstIssuanceRetryRefSchemaVersion             = 2
	EndpointPurgeRequestedRefSchemaVersion         = 2
	// The host-agent receipts below name the job the agent reported on. The job
	// is an outbox row; the receipt statement the agent signed already carries
	// the tenant's own scrambled number, so the event names the row by the
	// tenant's keyed reference instead of the raw row ID.
	WindowsLocalAccountScanObservedRefSchemaVersion = 2
	WindowsLocalAccountScanFailedRefSchemaVersion   = 2
	SSHTrustFleetObservedRefSchemaVersion           = 2
	EndpointRecoveryCheckedRefSchemaVersion         = 2
	EndpointRecoveryCheckFailedRefSchemaVersion     = 2
	ServiceDependentScanObservedRefSchemaVersion    = 2
	ServiceDependentScanFailedRefSchemaVersion      = 2
	ServiceDependentStepObservedRefSchemaVersion    = 2
	WindowsLocalRotationObservedRefSchemaVersion    = 2
	CertificateCustodyAttestedRefSchemaVersion      = 2
	ConnectorTakedownRequestedRefSchemaVersion      = 2
	// EndpointContainmentRequestedRefSchemaVersion follows version 2.
	EndpointContainmentRequestedRefSchemaVersion = 3
	// LifecycleKeyCompromiseRefEventSchemaVersion is the key-compromise
	// revocation (LifecycleKeyCompromiseEventSchemaVersion) whose containment
	// names its outbox row by reference.
	LifecycleKeyCompromiseRefEventSchemaVersion = 9
)

// outboxRefVersion is one event type whose payload names an outbox row, the
// first version that does so by reference, and the version whose privacy
// policy and shape the reference version repeats (the field set is unchanged).
type outboxRefVersion struct {
	EventType string
	Version   int
	Base      int
}

// OutboxRefVersions lists every converted event type. A new version is
// registered wherever known versions are listed: knownSchemaVersions, the
// privacy policy and shape tables of this package, and the core catalog of
// internal/events (for the types that live there).
var outboxRefVersions = []outboxRefVersion{
	{EventConnectorDeliveryRecorded, ConnectorDeliveryRefSchemaVersion, ConnectorReceiverCompletionSchemaVersion},
	{EventLifecycleRotationRecorded, LifecycleRotationRefSchemaVersion, 1},
	{EventNotificationDeliveryRecorded, NotificationDeliveryRefSchemaVersion, NotificationDeliveryRoutingSchemaVersion},
	{EventNotificationRead, NotificationReadRefSchemaVersion, 1},
	{EventRemediationPlaybookRunRecorded, RemediationPlaybookRunRefSchemaVersion, 1},
	{EventPQCPilotWaveDispatched, PQCPilotWaveDispatchedRefSchemaVersion, 1},
	{EventKeyCompromiseCAEffectCompleted, KeyCompromiseCAEffectCompletedRefSchemaVersion, 1},
	{EventKeyCompromiseEffectRetried, KeyCompromiseEffectRetriedRefSchemaVersion, 1},
	{EventOutboxReconciliationConflictRecorded, OutboxReconciliationConflictRefSchemaVersion, 1},
	{EventSecretSyncReceiverSettled, SecretSyncReceiverSettledRefSchemaVersion, 1},
	{EventFirstIssuanceRetryRequested, FirstIssuanceRetryRefSchemaVersion, 1},
	{"endpoint.purge.requested", EndpointPurgeRequestedRefSchemaVersion, 1},
	{"connector.takedown.requested", ConnectorTakedownRequestedRefSchemaVersion, 1},
	{"endpoint.containment.requested", EndpointContainmentRequestedRefSchemaVersion, 2},
	{EventIdentityRevoked, LifecycleKeyCompromiseRefEventSchemaVersion, LifecycleKeyCompromiseEventSchemaVersion},
	{EventIdentityRenewalFailed, LifecycleRenewalFailureRefEventSchemaVersion, LifecycleSideEffectEventSchemaVersion},
	{EventWindowsLocalAccountScanObserved, WindowsLocalAccountScanObservedRefSchemaVersion, 1},
	{EventWindowsLocalAccountScanFailed, WindowsLocalAccountScanFailedRefSchemaVersion, 1},
	{EventSSHTrustFleetObserved, SSHTrustFleetObservedRefSchemaVersion, 1},
	{EventEndpointRecoveryChecked, EndpointRecoveryCheckedRefSchemaVersion, 1},
	{EventEndpointRecoveryCheckFailed, EndpointRecoveryCheckFailedRefSchemaVersion, 1},
	{EventServiceDependentScanObserved, ServiceDependentScanObservedRefSchemaVersion, 1},
	{EventServiceDependentScanFailed, ServiceDependentScanFailedRefSchemaVersion, 1},
	{EventServiceDependentStepObserved, ServiceDependentStepObservedRefSchemaVersion, 1},
	{EventWindowsLocalRotationObserved, WindowsLocalRotationObservedRefSchemaVersion, 1},
	{EventCertificateCustodyAttested, CertificateCustodyAttestedRefSchemaVersion, 1},
}

// OutboxRefVersionOf returns the first schema version at which eventType names
// its outbox row by reference.
func OutboxRefVersionOf(eventType string) (int, bool) {
	for _, v := range outboxRefVersions {
		if v.EventType == eventType {
			return v.Version, true
		}
	}
	return 0, false
}

// OutboxRefEventTypes returns the converted event types with the version each
// begins naming its row by reference at, and the version it repeats.
func OutboxRefEventTypes() []struct {
	EventType string
	Version   int
	Base      int
} {
	out := make([]struct {
		EventType string
		Version   int
		Base      int
	}, len(outboxRefVersions))
	for i, v := range outboxRefVersions {
		out[i] = struct {
			EventType string
			Version   int
			Base      int
		}(v)
	}
	return out
}

// OutboxRowAt resolves an event's outbox field to the raw row ID under the
// strict shape rule: at or above the type's reference version the value must
// be a reference, below it a raw ID. ok is false for a value of the wrong
// shape for its version, or one this deployment did not make for the tenant.
func OutboxRowAt(tenantID, eventType string, schemaVersion int, value int64) (int64, bool) {
	refVersion, converted := OutboxRefVersionOf(eventType)
	if !converted {
		return OutboxRowID(tenantID, value)
	}
	if schemaVersion == 0 {
		schemaVersion = events.DefaultSchemaVersion
	}
	if (schemaVersion >= refVersion) != tenantview.IsRef(value) {
		return 0, false
	}
	return OutboxRowID(tenantID, value)
}

// OutboxRowAtPtr is OutboxRowAt for an optional field. A nil field stays nil.
func OutboxRowAtPtr(tenantID, eventType string, schemaVersion int, value *int64) (*int64, error) {
	if value == nil {
		return nil, nil
	}
	row, ok := OutboxRowAt(tenantID, eventType, schemaVersion, *value)
	if !ok {
		return nil, fmt.Errorf("projections: outbox field is not a valid %s for %s v%d", outboxFieldShape(eventType, schemaVersion), eventType, schemaVersion)
	}
	return &row, nil
}

func outboxFieldShape(eventType string, schemaVersion int) string {
	if refVersion, ok := OutboxRefVersionOf(eventType); ok && schemaVersion >= refVersion {
		return "outbox reference"
	}
	return "raw outbox ID"
}

// copyOutboxRefPolicies repeats each base version's privacy policy or shape
// for the version that names the row by reference: the field set is the same.
func copyOutboxRefPolicies[V any](table map[privacyEventPolicyKey]V) {
	for _, v := range outboxRefVersions {
		if base, ok := table[privacyEventPolicyKey{EventType: v.EventType, Version: v.Base}]; ok {
			table[privacyEventPolicyKey{EventType: v.EventType, Version: v.Version}] = base
		}
	}
}
