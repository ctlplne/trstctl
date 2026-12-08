// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"math"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/tenantview"
)

// Event references for stream positions (C0543, M0067).
//
// The event stream is shared by every tenant, so an event sequence number is a
// counter of everyone's activity. A tenant reads the bytes of its own events,
// so a new event must not carry one. From the version listed in
// streamRefVersions an event names a stream position by the tenant's keyed
// reference (tenantview.StreamPosition) in the field that used to hold the raw
// number; earlier versions keep the raw number for replay.
//
// The rule is strict in both directions (SequenceAt), like OutboxRowAt: at or
// above the reference version the value must be a reference, below it a raw
// number. A binary that does not know the version refuses the event
// (ErrUnknownSchemaVersion) instead of reading a reference as a position.
//
// A server that must compare positions (a watermark, a boundary) resolves the
// reference first and compares raw numbers; a reference carries no order.

// Reference versions of the event types converted for stream positions (the
// quarantine resolution declares its own beside its payload).
const (
	// AuditFeedScheduleCheckedRefSchemaVersion names the feed's configuration
	// event by the tenant's keyed reference.
	AuditFeedScheduleCheckedRefSchemaVersion = 2
	// CBOMImportReconciledRefSchemaVersion names the first observation of an
	// import by the tenant's keyed reference.
	CBOMImportReconciledRefSchemaVersion = 2
	// OutboxReconciliationConflictStreamRefSchemaVersion follows
	// OutboxReconciliationConflictRefSchemaVersion (2), which named the outbox row
	// by reference. Version 3 also names the source event by reference.
	OutboxReconciliationConflictStreamRefSchemaVersion = 3
)

// streamRefVersion is one event type whose payload names a stream position,
// the first version that does so by reference, and the version whose privacy
// policy and shape the reference version repeats (the field set is unchanged).
type streamRefVersion struct {
	EventType string
	Version   int
	Base      int
}

// streamRefVersions lists every event type converted for stream positions. A
// new version is registered wherever known versions are listed:
// knownSchemaVersions, the privacy policy and shape tables of this package.
var streamRefVersions = []streamRefVersion{
	{EventProjectionTenantQuarantineResolved, ProjectionTenantQuarantineResolvedRefSchemaVersion, ProjectionTenantQuarantineResolvedSchemaVersion},
	{EventAuditFeedScheduleChecked, AuditFeedScheduleCheckedRefSchemaVersion, 1},
	{EventCBOMImportReconciled, CBOMImportReconciledRefSchemaVersion, 1},
	{EventOutboxReconciliationConflictRecorded, OutboxReconciliationConflictStreamRefSchemaVersion, OutboxReconciliationConflictRefSchemaVersion},
	{audit.EventTypeArchived, audit.ArchivedEventRefSchemaVersion, audit.ArchivedEventSchemaVersion},
	{EventSecretRotationScheduleRan, SecretRotationScheduleRanRefSchemaVersion, SecretRotationScheduleRanEventSchemaVersion},
}

// familyStreamRefVersions lists the converted event types of attached families
// (agent delegation, succession). They are not in knownSchemaVersions: the
// family decoder is what refuses a version it does not know, with
// eventspec.ErrUnknownSchemaVersion, and the projection layer confines the
// tenant (confineApplyFailure). Their privacy policies and shapes register with
// the family (the eventpolicy subpackages), not in this package's tables, so
// the signer never links them (AN-4).
//
// A reader may rely on that refusal only because the decoders of both families
// reject a newer version of a known type from the release that introduced these
// versions: a replica older than that release skips the event instead.
var familyStreamRefVersions = []streamRefVersion{
	{delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV2, delegation.RevocationDirectiveSchemaV1},
	{succession.TypeKEMRewrapRequested, succession.KEMRewrapRequestedSchemaV2, succession.KEMRewrapRequestedSchemaV1},
}

// FamilyStreamRefEventTypes returns the family event types converted for stream
// positions, with the version each names its position by reference at and the
// version it repeats.
func FamilyStreamRefEventTypes() []struct {
	EventType string
	Version   int
	Base      int
} {
	out := make([]struct {
		EventType string
		Version   int
		Base      int
	}, len(familyStreamRefVersions))
	for i, v := range familyStreamRefVersions {
		out[i] = struct {
			EventType string
			Version   int
			Base      int
		}(v)
	}
	return out
}

// StreamRefVersionOf returns the first schema version at which eventType names
// its stream positions by reference.
func StreamRefVersionOf(eventType string) (int, bool) {
	for _, list := range [][]streamRefVersion{streamRefVersions, familyStreamRefVersions} {
		for _, v := range list {
			if v.EventType == eventType {
				return v.Version, true
			}
		}
	}
	return 0, false
}

// EventSequenceRef is the value a new event carries for stream position seq.
// A position that cannot be referenced (no key, 2^52 or more) becomes zero,
// which every reader refuses.
func EventSequenceRef(tenantID string, seq uint64) uint64 {
	if seq == 0 {
		return 0
	}
	if seq > math.MaxInt64 {
		return 0
	}
	ref := tenantview.EncodeRef(tenantID, tenantview.StreamPosition, int64(seq)) // #nosec G115 -- seq is at most MaxInt64 (CWE-190)
	if ref <= 0 {
		return 0
	}
	return uint64(ref)
}

// SequenceAt resolves an event's stream-position field to the raw sequence
// under the strict shape rule: at or above the type's reference version the
// value must be a reference, below it a raw number. ok is false for a value of
// the wrong shape for its version, or one this deployment did not make for the
// tenant.
func SequenceAt(tenantID, eventType string, schemaVersion int, value uint64) (uint64, bool) {
	refVersion, converted := StreamRefVersionOf(eventType)
	if !converted {
		return 0, false
	}
	return SequenceAtVersion(tenantID, refVersion, schemaVersion, value)
}

// SequenceAtVersion is SequenceAt for an event type whose reference version is
// declared by its own package (a package that imports this one cannot be listed
// in streamRefVersions): at or above refVersion the value must be a reference,
// below it a raw number.
func SequenceAtVersion(tenantID string, refVersion, schemaVersion int, value uint64) (uint64, bool) {
	if value > math.MaxInt64 {
		return 0, false
	}
	if schemaVersion == 0 {
		schemaVersion = events.DefaultSchemaVersion
	}
	v := int64(value) // #nosec G115 -- value is at most MaxInt64 (CWE-190)
	if (schemaVersion >= refVersion) != tenantview.IsRef(v) {
		return 0, false
	}
	raw, ok := tenantview.DecodeRef(tenantID, tenantview.StreamPosition, v)
	if !ok {
		return 0, false
	}
	return uint64(raw), true // #nosec G115 -- DecodeRef returns a positive value (CWE-190)
}

// copyStreamRefPolicies repeats each base version's privacy policy or shape
// for the version that names the position by reference: the field set is the
// same.
func copyStreamRefPolicies[V any](table map[privacyEventPolicyKey]V) {
	for _, v := range streamRefVersions {
		if base, ok := table[privacyEventPolicyKey{EventType: v.EventType, Version: v.Base}]; ok {
			table[privacyEventPolicyKey{EventType: v.EventType, Version: v.Version}] = base
		}
	}
}
