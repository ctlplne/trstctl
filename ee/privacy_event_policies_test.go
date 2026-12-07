// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	enterprise "trstctl.com/trstctl/ee"
	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/silo"
	"trstctl.com/trstctl/internal/agentid/delegation"
	agidrevoke "trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/decommission/retirement"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
	"trstctl.com/trstctl/internal/store"
)

func TestLicensedProductionPrivacyCatalogIsRegistered(t *testing.T) {
	covered := 0
	for _, schema := range enterprise.LicensedProductionPrivacyEventSchemas() {
		if !events.HasPrivacyEventPolicy(schema.EventType, schema.SchemaVersion) {
			t.Errorf("licensed event %s v%d has no privacy policy", schema.EventType, schema.SchemaVersion)
		}
		count, err := events.ValidatePrivacyEventPolicySubjectFixtures(schema.EventType, schema.SchemaVersion)
		if err != nil {
			t.Errorf("licensed event %s v%d subject fixture: %v", schema.EventType, schema.SchemaVersion, err)
		}
		covered += count
	}
	if covered == 0 {
		t.Fatal("licensed production privacy catalog exercised no subject-bearing paths")
	}
}

func TestProviderWithdrawalHasPrivacyPolicy(t *testing.T) {
	if !events.HasPrivacyEventPolicy(provider.AuditBreakGlassWithdrawn, 1) {
		t.Fatal("requester withdrawal cannot be appended without its licensed privacy policy")
	}
}

func TestPQCHostRollbackRequestedPrivacySchemaIsVersioned(t *testing.T) {
	const eventType = "licensed_crypto.migration.tls_posture.rollback_requested"
	legacy := []byte(`{"run_id":"run-a","intents":[{"target_id":"target-a","asset_ids":["asset-a"],"idempotency_key":"rollback-a","payload":{"sealed":"fixture"}}]}`)
	host := []byte(`{"run_id":"run-b","intents":[{"target_id":"target-b","asset_ids":["asset-b"],"idempotency_key":"rollback-b","payload":{"sealed":"fixture"},"required_agent_id":"agent-b"}]}`)
	relayRole := []byte(`{"run_id":"run-c","intents":[{"target_id":"target-c","asset_ids":["asset-c"],"idempotency_key":"rollback-c","payload":{"sealed":"fixture"},"required_agent_id":"agent-c","required_agent_role":"network"}]}`)
	tests := []struct {
		name    string
		version int
		data    []byte
		accept  bool
	}{
		{"legacy v1", 1, legacy, true},
		{"host field forbidden in v1", 1, host, false},
		{"host field admitted in v2", 2, host, true},
		{"unreviewed host field forbidden in v2", 2, []byte(`{"run_id":"run-b","intents":[{"target_id":"target-b","asset_ids":["asset-b"],"idempotency_key":"rollback-b","payload":{"sealed":"fixture"},"required_agent_id":"agent-b","unexpected":"unsafe"}]}`), false},
		{"agent role forbidden in v2", 2, relayRole, false},
		{"agent role admitted in v3", 3, relayRole, true},
		{"host assignment admitted in v3", 3, host, true},
	}
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true,
	}, events.WithRequiredPrivacyEventPolicies(),
		// Admit every exact table case, including the rejected schema cases.
		// That keeps privacy-policy rejection, rather than fixture admission,
		// responsible for the negative assertions.
		events.WithAppendAdmission(func(admitted context.Context, candidate events.Event,
			publish func(context.Context) (events.Event, error),
		) (events.Event, error) {
			if candidate.Type != eventType || candidate.TenantID != store.ZeroUUID {
				return events.Event{}, events.ErrFixtureSealedAdmissionRequired
			}
			for _, test := range tests {
				if candidate.SchemaVersion == test.version && bytes.Equal(candidate.Data, test.data) {
					return publish(admitted)
				}
			}
			return events.Event{}, events.ErrFixtureSealedAdmissionRequired
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := log.Append(t.Context(), events.Event{TenantID: store.ZeroUUID,
				Type: eventType, SchemaVersion: test.version, Data: test.data})
			if (err == nil) != test.accept {
				t.Fatalf("append v%d accepted=%t, want %t: %v", test.version, err == nil, test.accept, err)
			}
		})
	}
}

// fullBinaryProducerPrivacyCoordinates is intentionally maintained separately
// from ee.LicensedProductionPrivacyEventSchemas. It is the test-side census of
// every full-binary producer family, so adding a catalog row cannot make its own
// denominator grow and silently certify an event no producer owns.
func fullBinaryProducerPrivacyCoordinates() []events.ProductionPrivacyEventSchema {
	return []events.ProductionPrivacyEventSchema{
		{EventType: provider.AuditTenantProvisioned, SchemaVersion: 1},
		{EventType: provider.AuditTenantSuspended, SchemaVersion: 1},
		{EventType: provider.AuditTenantResumed, SchemaVersion: 1},
		{EventType: provider.AuditTenantOffboarded, SchemaVersion: 1},
		{EventType: provider.AuditTenantErasureRequested, SchemaVersion: 1},
		{EventType: provider.AuditUnregisteredTenantOffboarded, SchemaVersion: 1},
		{EventType: provider.AuditTenantErasureFailed, SchemaVersion: 1},
		{EventType: provider.AuditTenantErasureCompleted, SchemaVersion: 1},
		{EventType: provider.EventDelegationGranted, SchemaVersion: 1},
		{EventType: provider.EventDelegationRevoked, SchemaVersion: 1},
		{EventType: provider.EventOperatorUpserted, SchemaVersion: 1},
		{EventType: provider.EventOperatorOffboarded, SchemaVersion: 1},
		{EventType: provider.EventOperatorRoleRevoked, SchemaVersion: 1},
		{EventType: provider.EventRoleUpserted, SchemaVersion: 1},
		{EventType: provider.EventTemplateRecorded, SchemaVersion: 1},
		{EventType: provider.EventTenantTemplateApplied, SchemaVersion: 1},
		{EventType: provider.EventRoleDeleted, SchemaVersion: 1},
		{EventType: provider.EventTenantQuotaSet, SchemaVersion: 1},
		{EventType: provider.EventTenantBrandSet, SchemaVersion: 1},
		{EventType: provider.EventTenantBillingCompanySet, SchemaVersion: 1},
		{EventType: provider.EventTenantBillingCompanyCleared, SchemaVersion: 1},
		{EventType: provider.AuditProviderActionRefused, SchemaVersion: 1},
		{EventType: provider.AuditProviderTenantRead, SchemaVersion: 1},
		{EventType: provider.AuditBreakGlassRequested, SchemaVersion: 1},
		{EventType: provider.AuditBreakGlassConsented, SchemaVersion: 1},
		{EventType: provider.AuditBreakGlassDenied, SchemaVersion: 1},
		{EventType: provider.AuditBreakGlassWithdrawn, SchemaVersion: 1},
		{EventType: provider.AuditBreakGlassAccessed, SchemaVersion: 1},
		{EventType: "provider.isolation.drill", SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingPrepared, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingCompleted, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingRollbackCompleted, SchemaVersion: 1},
		{EventType: pqcmigration.EventTLSFindingFailed, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingApplied, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingRenewed, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateFindingRolledBack, SchemaVersion: 1},
		{EventType: pqcmigration.EventCertificateRollbackRequested, SchemaVersion: 1},
		{EventType: "licensed_crypto.migration.tls_posture.rollback_requested", SchemaVersion: 1},
		{EventType: "licensed_crypto.migration.tls_posture.rollback_requested", SchemaVersion: 2},
		{EventType: "licensed_crypto.migration.tls_posture.rollback_requested", SchemaVersion: 3},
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
		{EventType: "kmip.state.object.created", SchemaVersion: 1},
		{EventType: "kmip.state.object.registered", SchemaVersion: 1},
		{EventType: "kmip.state.object.rekeyed", SchemaVersion: 1},
		{EventType: "kmip.state.object.revoked", SchemaVersion: 1},
		{EventType: "kmip.state.object.destroyed", SchemaVersion: 1},
		{EventType: "kmip.state.object.activated", SchemaVersion: 1},
		{EventType: "kmip.state.object.attributes", SchemaVersion: 1},
		{EventType: "kmip.unauthenticated", SchemaVersion: 1},
		{EventType: "kmip.object.created", SchemaVersion: 1},
		{EventType: "kmip.object.registered", SchemaVersion: 1},
		{EventType: "kmip.object.rekeyed", SchemaVersion: 1},
		{EventType: "kmip.object.revoke", SchemaVersion: 1},
		{EventType: "kmip.object.destroyed", SchemaVersion: 1},
		{EventType: "kmip.object.activated", SchemaVersion: 1},
		{EventType: "kmip.object.attributes_changed", SchemaVersion: 1},
		{EventType: "kmip.object.get", SchemaVersion: 1},
		{EventType: "kmip.object.signed", SchemaVersion: 1},
		{EventType: "kmip.object.denied", SchemaVersion: 1},
		{EventType: silo.LaneProbeEventType, SchemaVersion: 1},
		{EventType: misuse.EventFindingDetected, SchemaVersion: 1},
		{EventType: misuse.EventPolicySet, SchemaVersion: 1},
		{EventType: misuse.EventIncidentOpened, SchemaVersion: 1},
		{EventType: misuse.EventIncidentClosed, SchemaVersion: 1},
		{EventType: delegation.TypeDelegationRecorded, SchemaVersion: delegation.DelegationRecordedSchemaV1},
		{EventType: delegation.TypeIssuanceRecorded, SchemaVersion: delegation.IssuanceRecordedSchemaV1},
		{EventType: delegation.TypeIssuanceReserved, SchemaVersion: delegation.IssuanceReservedSchemaV1},
		{EventType: delegation.TypeRefusalRecorded, SchemaVersion: delegation.RefusalRecordedSchemaV1},
		{EventType: delegation.TypeRevocationDirective, SchemaVersion: delegation.RevocationDirectiveSchemaV1},
		// PCAS succession events register their policies in internal/succession/orchestrator.
	}
}

func TestFullBinaryProducerVocabularyAndPrivacyCatalogHaveSetEquality(t *testing.T) {
	producerSet := make(map[events.ProductionPrivacyEventSchema]struct{})
	for _, schema := range fullBinaryProducerPrivacyCoordinates() {
		if _, duplicate := producerSet[schema]; duplicate {
			t.Errorf("full-binary producer census repeats %s v%d", schema.EventType, schema.SchemaVersion)
		}
		producerSet[schema] = struct{}{}
	}
	catalogSet := make(map[events.ProductionPrivacyEventSchema]struct{})
	for _, schema := range enterprise.LicensedProductionPrivacyEventSchemas() {
		if _, duplicate := catalogSet[schema]; duplicate {
			t.Errorf("licensed privacy catalog repeats %s v%d", schema.EventType, schema.SchemaVersion)
		}
		catalogSet[schema] = struct{}{}
	}
	for schema := range producerSet {
		if _, present := catalogSet[schema]; !present {
			t.Errorf("full-binary producer %s v%d is missing from the licensed privacy catalog", schema.EventType, schema.SchemaVersion)
		}
		if !events.HasPrivacyEventPolicy(schema.EventType, schema.SchemaVersion) {
			t.Errorf("full-binary producer %s v%d has no privacy policy", schema.EventType, schema.SchemaVersion)
		}
	}
	for schema := range catalogSet {
		if _, present := producerSet[schema]; !present {
			t.Errorf("licensed privacy catalog has orphan coordinate %s v%d with no producer census entry", schema.EventType, schema.SchemaVersion)
		}
	}
}

func TestRetirementPrivacyPoliciesCoverEveryImmutableEventShape(t *testing.T) {
	for _, schema := range []events.ProductionPrivacyEventSchema{
		{EventType: retirement.TypeRetirementRequested, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRequested, SchemaVersion: retirement.SchemaV2},
		{EventType: retirement.TypeRetirementRetryRequested, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRefused, SchemaVersion: retirement.SchemaV1},
		{EventType: retirement.TypeRetirementRefused, SchemaVersion: retirement.SchemaV2},
		{EventType: retirement.TypeDestructionRecorded, SchemaVersion: retirement.SchemaV1},
	} {
		if !events.HasPrivacyEventPolicy(schema.EventType, schema.SchemaVersion) {
			t.Fatalf("retirement event %s v%d has no privacy policy", schema.EventType, schema.SchemaVersion)
		}
		if _, err := events.ValidatePrivacyEventPolicySubjectFixtures(schema.EventType, schema.SchemaVersion); err != nil {
			t.Fatalf("retirement event %s v%d privacy fixture: %v", schema.EventType, schema.SchemaVersion, err)
		}
	}
}

func TestLicensedProviderAuthorityRewriteStillDecodes(t *testing.T) {
	const subject = "operator@example.test"
	payload := provider.AuthorityEvent{
		Tenant: &provider.Tenant{
			ID: "tenant-a", Slug: "customer-" + subject, Name: "Customer " + subject,
			Status: provider.TenantActive, CreatedAt: time.Unix(1_700_000_000, 0).UTC(),
			UpdatedAt: time.Unix(1_700_000_100, 0).UTC(),
		},
		EffectiveAt: time.Unix(1_700_000_100, 0).UTC(),
		Audit: provider.AuditEvent{
			Type: provider.AuditTenantProvisioned, TenantID: "tenant-a",
			OperatorID: subject, OperatorEmail: subject, Reason: "created for " + subject,
			At: time.Unix(1_700_000_100, 0).UTC(),
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, changed, err := events.PseudonymizeEventDataForSubject(
		raw, "tenant-a", subject, provider.AuditTenantProvisioned, 1,
	)
	if err != nil || !changed {
		t.Fatalf("provider rewrite changed=%t err=%v data=%s", changed, err, rewritten)
	}
	if bytes.Contains(rewritten, []byte(subject)) {
		t.Fatalf("provider rewrite retained subject: %s", rewritten)
	}
	var decoded provider.AuthorityEvent
	if err := json.Unmarshal(rewritten, &decoded); err != nil {
		t.Fatalf("rewritten provider authority no longer decodes: %v", err)
	}
	want := privacyref.Placeholder(privacyref.SubjectRef("tenant-a", subject))
	if decoded.Audit.OperatorID != want || decoded.Audit.OperatorEmail != want || decoded.Audit.Reason != "" {
		t.Fatalf("provider audit rewrite = %+v, want placeholder identities and cleared reason", decoded.Audit)
	}
}

func TestLicensedProviderErasureRewritePreservesRecoveryBinding(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventType string
		absent    bool
	}{
		{"registered request", provider.AuditTenantErasureRequested, false},
		{"unregistered request", provider.AuditTenantErasureRequested, true},
		{"unregistered completion", provider.AuditUnregisteredTenantOffboarded, true},
		{"registered completion", provider.AuditTenantErasureCompleted, false},
		{"unregistered verified completion", provider.AuditTenantErasureCompleted, true},
		{"registered refusal", provider.AuditTenantErasureFailed, false},
		{"unregistered refusal", provider.AuditTenantErasureFailed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const subject = "operator@example.test"
			payload := provider.AuthorityEvent{
				Tenant: &provider.Tenant{ID: "tenant-a", Slug: "customer-" + subject,
					Name: "Customer " + subject, Status: provider.TenantOffboarding},
				Erasure: &provider.TenantErasureRequest{RegistrationIdentity: "registration-1", RegistrationSequence: 42,
					Actor: events.Actor{Subject: subject, Roles: []string{"admin"}}},
				RequestBinding: "retained-request-digest",
				Audit: provider.AuditEvent{Type: tc.eventType, TenantID: "tenant-a",
					OperatorID: subject, OperatorEmail: subject, Reason: "erase for " + subject},
			}
			if tc.absent {
				payload.Erasure.RegistrationIdentity, payload.Erasure.RegistrationSequence = "", 0
				payload.Erasure.RegistrationAbsent = true
			}
			if tc.eventType == provider.AuditUnregisteredTenantOffboarded || tc.eventType == provider.AuditTenantErasureCompleted {
				payload.Tenant.Status = provider.TenantOffboarded
			}
			if tc.eventType == provider.AuditTenantErasureFailed {
				payload.Tenant.Status = provider.TenantOffboardFailed
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			rewritten, changed, err := events.PseudonymizeEventDataForSubject(raw, "tenant-a", subject, tc.eventType, 1)
			if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
				t.Fatalf("erasure rewrite changed=%t err=%v data=%s", changed, err, rewritten)
			}
			var decoded provider.AuthorityEvent
			if err := json.Unmarshal(rewritten, &decoded); err != nil {
				t.Fatal(err)
			}
			want := privacyref.Placeholder(privacyref.SubjectRef("tenant-a", subject))
			if decoded.Erasure == nil || decoded.Erasure.Actor.Subject != want || decoded.Audit.OperatorID != want ||
				decoded.Audit.OperatorEmail != want || decoded.Audit.Reason != "" {
				t.Fatalf("actor and audit lost consistent subject binding: %+v", decoded)
			}
			if decoded.Erasure.RegistrationIdentity != payload.Erasure.RegistrationIdentity ||
				decoded.Erasure.RegistrationSequence != payload.Erasure.RegistrationSequence ||
				decoded.Erasure.RegistrationAbsent != payload.Erasure.RegistrationAbsent || decoded.RequestBinding != payload.RequestBinding ||
				len(decoded.Erasure.Actor.Roles) != 1 || decoded.Erasure.Actor.Roles[0] != "admin" {
				t.Fatalf("rewrite changed retained recovery authority: %+v", decoded)
			}
		})
	}
}

func TestLicensedDelegationDirectiveRewriteStillDecodes(t *testing.T) {
	const subject = "agent@example.test"
	payload := delegation.RevocationDirectiveV1{
		TenantID: "tenant-a", SubjectID: subject, Reason: "retire " + subject, Watermark: 42,
	}
	event, err := delegation.Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, changed, err := events.PseudonymizeEventDataForSubject(
		event.Data, event.TenantID, subject, event.Type, event.SchemaVersion,
	)
	if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
		t.Fatalf("delegation rewrite changed=%t err=%v data=%s", changed, err, rewritten)
	}
	decoded, err := delegation.Decode(eventspec.Event{
		Type: event.Type, TenantID: event.TenantID, SchemaVersion: event.SchemaVersion, Data: rewritten,
	})
	if err != nil {
		t.Fatalf("rewritten delegation directive no longer decodes: %v", err)
	}
	directive, ok := decoded.(delegation.RevocationDirectiveV1)
	if !ok || directive.SubjectID == subject || directive.Reason != "" {
		t.Fatalf("delegation directive rewrite = %#v", decoded)
	}
}
