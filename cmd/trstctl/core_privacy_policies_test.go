// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"trstctl.com/trstctl/internal/adcsforests"
	"trstctl.com/trstctl/internal/cmdbsync"
	"trstctl.com/trstctl/internal/estate"

	"trstctl.com/trstctl/internal/agentid/delegation"
	agidrevoke "trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/decommission/retirement"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
)

// coreFamilyPrivacyCoordinates is the census of every event (type, schema)
// appended by the core families (PQC migration, AGID, XREC, VDEC). The served
// event log opens with WithRequiredPrivacyEventPolicies and refuses an append
// that has no registered policy, so each coordinate must be registered by core
// code alone: this test runs in the default link and under -tags trstctl_core,
// where ee/ is not linked at all (AN-9).
func coreFamilyPrivacyCoordinates() []events.ProductionPrivacyEventSchema {
	const rollback = "licensed_crypto.migration.tls_posture.rollback_requested"
	out := []events.ProductionPrivacyEventSchema{
		{EventType: estate.EventShareAllowed, SchemaVersion: 1},
		{EventType: estate.EventShareEnded, SchemaVersion: 1},
		{EventType: estate.EventShareFetched, SchemaVersion: 1},
		{EventType: estate.EventShareConfirmed, SchemaVersion: 1},
		{EventType: estate.EventInstallationRegistered, SchemaVersion: 1},
		{EventType: estate.EventInstallationRemoved, SchemaVersion: 1},
		{EventType: estate.EventCollectRequested, SchemaVersion: 1},
		{EventType: estate.EventInstallationScheduleSet, SchemaVersion: 1},
		{EventType: estate.EventCollectOnceRequested, SchemaVersion: 1},
		{EventType: estate.EventCollectStarted, SchemaVersion: 1},
		{EventType: estate.EventCollectFailed, SchemaVersion: 1},
		{EventType: estate.EventImportStarted, SchemaVersion: 1},
		{EventType: estate.EventImportChunk, SchemaVersion: 1},
		{EventType: estate.EventImportCompleted, SchemaVersion: 1},
		{EventType: estate.EventConflictDecided, SchemaVersion: 1},
		{EventType: estate.EventViewerSet, SchemaVersion: 1},
		{EventType: adcsforests.EventForestSaved, SchemaVersion: 1},
		{EventType: adcsforests.EventForestRemoved, SchemaVersion: 1},
		{EventType: adcsforests.EventReadQueued, SchemaVersion: 1},
		{EventType: adcsforests.EventScheduleSet, SchemaVersion: 1},
		{EventType: adcsforests.EventReadAuthorized, SchemaVersion: 1},
		{EventType: adcsforests.EventReadPage, SchemaVersion: 1},
		{EventType: adcsforests.EventProgramSaved, SchemaVersion: 1},
		{EventType: adcsforests.EventProgramRemoved, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupDecided, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupStarting, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupOutcome, SchemaVersion: 1},
		{EventType: adcsforests.EventExceptionAccepted, SchemaVersion: 1},
		{EventType: adcsforests.EventAuthorityRetired, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceSaved, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstancePreviewed, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceEnabled, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceDisabled, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceRemoved, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceState, SchemaVersion: 1},
		{EventType: cmdbsync.EventCreateAttempted, SchemaVersion: 1},
		{EventType: cmdbsync.EventItemRecorded, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingPrepared, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingCompleted, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingRollbackCompleted, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingFailed, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingApplied, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingRenewed, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingRolledBack, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateRollbackRequested, SchemaVersion: 1},
		{EventType: rollback, SchemaVersion: 1},
		{EventType: rollback, SchemaVersion: 2},
		{EventType: rollback, SchemaVersion: 3},
		{EventType: agidrevoke.TypeRevocationEffectRecorded, SchemaVersion: agidrevoke.RevocationEffectSchemaV1},
		{EventType: agidrevoke.TypeRevocationIntervalExceeded, SchemaVersion: agidrevoke.RevocationIntervalExceededSchemaV1},
		{EventType: agidrevoke.TypeRevocationTerminal, SchemaVersion: agidrevoke.RevocationTerminalSchemaV1},
		{EventType: rounds.EventTypeRoundInitiated, SchemaVersion: 1},
		{EventType: rounds.EventTypeRoundAgreement, SchemaVersion: 1},
		{EventType: rounds.EventTypeRoundStaleness, SchemaVersion: 1},
		{EventType: rounds.EventTypeRoundWitnessFailed, SchemaVersion: 1},
		{EventType: rounds.EventTypeRoundPlaneFailed, SchemaVersion: 1},
		{EventType: witness.EventTypeWitnessRecorded, SchemaVersion: 1},
		{EventType: witness.EventTypeWitnessCountersigned, SchemaVersion: 1},
		{EventType: witness.EventTypeWitnessDisputed, SchemaVersion: 1},
		{EventType: quarantine.EventTypeEntered, SchemaVersion: 1},
		{EventType: quarantine.EventTypeRefused, SchemaVersion: 1},
		{EventType: quarantine.EventTypeCompleted, SchemaVersion: 1},
		{EventType: quarantine.EventTypeReleased, SchemaVersion: 1},
		{EventType: depstate.TypeDependencyRegistered, SchemaVersion: depstate.SchemaV1},
		{EventType: depstate.TypeDependencyReleased, SchemaVersion: depstate.SchemaV1},
		{EventType: depstate.TypeDependencyErasureDesignated, SchemaVersion: depstate.SchemaV1},
		{EventType: depstate.TypeReprotectionCompleted, SchemaVersion: depstate.SchemaV1},
		{EventType: depstate.TypeRevocationCompleted, SchemaVersion: depstate.SchemaV1},
		{EventType: reprotect.TypeCredentialSupersession, SchemaVersion: depstate.SchemaV1},
		{EventType: reprotect.TypeCredentialPlan, SchemaVersion: depstate.SchemaV1},
		{EventType: retirement.TypeRetirementRequested, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRequested, SchemaVersion: retirement.SchemaV2},
		{EventType: retirement.TypeRetirementRetryRequested, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRefused, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRefused, SchemaVersion: retirement.SchemaV2},
		{EventType: retirement.TypeDestructionRecorded, SchemaVersion: retirement.SchemaV1},
		{EventType: delegation.TypeDelegationRecorded, SchemaVersion: delegation.DelegationRecordedSchemaV1},
		{EventType: delegation.TypeIssuanceRecorded, SchemaVersion: delegation.IssuanceRecordedSchemaV1},
		{EventType: delegation.TypeIssuanceReserved, SchemaVersion: delegation.IssuanceReservedSchemaV1},
		{EventType: delegation.TypeRefusalRecorded, SchemaVersion: delegation.RefusalRecordedSchemaV1},
		{EventType: delegation.TypeRevocationDirective, SchemaVersion: delegation.RevocationDirectiveSchemaV1},
	}
	// KMIP is free core: its replay-state and audit events register in internal/kmip.
	for _, eventType := range []string{
		"kmip.state.object.created", "kmip.state.object.registered", "kmip.state.object.rekeyed",
		"kmip.state.object.revoked", "kmip.state.object.destroyed", "kmip.state.object.activated",
		"kmip.state.object.attributes", "kmip.unauthenticated", "kmip.object.created",
		"kmip.object.registered", "kmip.object.rekeyed", "kmip.object.revoke", "kmip.object.destroyed",
		"kmip.object.activated", "kmip.object.attributes_changed", "kmip.object.get",
		"kmip.object.signed", "kmip.object.denied",
	} {
		out = append(out, events.ProductionPrivacyEventSchema{EventType: eventType, SchemaVersion: 1})
	}
	return out
}

func TestCoreFamilyEventsHaveRegisteredPrivacyPoliciesWithoutEE(t *testing.T) {
	covered := 0
	for _, schema := range coreFamilyPrivacyCoordinates() {
		if !events.HasPrivacyEventPolicy(schema.EventType, schema.SchemaVersion) {
			t.Errorf("core-family event %s v%d has no privacy policy in this link; the served log would refuse its append",
				schema.EventType, schema.SchemaVersion)
			continue
		}
		n, err := events.ValidatePrivacyEventPolicySubjectFixtures(schema.EventType, schema.SchemaVersion)
		if err != nil {
			t.Errorf("core-family event %s v%d subject fixture: %v", schema.EventType, schema.SchemaVersion, err)
		}
		covered += n
	}
	if covered == 0 {
		t.Fatal("core-family privacy census exercised no subject-bearing path")
	}
}
