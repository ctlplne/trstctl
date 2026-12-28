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
	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/ee/adcsforests"
	"trstctl.com/trstctl/ee/appliancehsm"
	"trstctl.com/trstctl/ee/cmdbsync"
	"trstctl.com/trstctl/ee/estate"
	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/ee/pamcases"
	"trstctl.com/trstctl/ee/policyfleet"
	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/silo"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/decommission/retirement"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacyref"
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
		{EventType: provider.AuditTenantErasureCompleted, SchemaVersion: 2},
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
		{EventType: provider.AuditBreakGlassEnded, SchemaVersion: 1},
		{EventType: provider.AuditProviderWorkOpened, SchemaVersion: 1},
		{EventType: provider.EventDNSNamePermitted, SchemaVersion: 1},
		{EventType: provider.EventDNSNameProofChecked, SchemaVersion: 1},
		{EventType: provider.EventSignInSaved, SchemaVersion: 1},
		{EventType: provider.EventSignInTested, SchemaVersion: 1},
		{EventType: provider.EventSignInSwitchedOn, SchemaVersion: 1},
		{EventType: provider.EventSignInSwitchedOff, SchemaVersion: 1},
		{EventType: provider.EventSignInUsed, SchemaVersion: 1},
		{EventType: provider.EventDNSNameRequested, SchemaVersion: 1},
		{EventType: provider.EventDNSNameWithdrawn, SchemaVersion: 1},
		{EventType: "provider.isolation.drill", SchemaVersion: 1},
		{EventType: silo.LaneProbeEventType, SchemaVersion: 1},
		{EventType: misuse.EventFindingDetected, SchemaVersion: 1},
		{EventType: misuse.EventPolicySet, SchemaVersion: 1},
		{EventType: misuse.EventIncidentOpened, SchemaVersion: 1},
		{EventType: misuse.EventIncidentClosed, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceSaved, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstancePreviewed, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceEnabled, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceDisabled, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceRemoved, SchemaVersion: 1},
		{EventType: cmdbsync.EventInstanceState, SchemaVersion: 1},
		{EventType: cmdbsync.EventItemRecorded, SchemaVersion: 1},
		{EventType: policyfleet.EventReleaseDrafted, SchemaVersion: 1},
		{EventType: policyfleet.EventReleasePublished, SchemaVersion: 1},
		{EventType: policyfleet.EventSiteEnrolled, SchemaVersion: 1},
		{EventType: policyfleet.EventSiteRemoved, SchemaVersion: 1},
		{EventType: policyfleet.EventSiteAsked, SchemaVersion: 1},
		{EventType: policyfleet.EventSiteReported, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutStarted, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutAdvanced, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutPaused, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutHalted, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutResumed, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutLeftOut, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutCompleted, SchemaVersion: 1},
		{EventType: policyfleet.EventRolloutTakenBack, SchemaVersion: 1},
		{EventType: policyfleet.EventCenterAccepted, SchemaVersion: 1},
		{EventType: policyfleet.EventCenterChanged, SchemaVersion: 1},
		{EventType: policyfleet.EventCenterEnded, SchemaVersion: 1},
		{EventType: policyfleet.EventOfferReceived, SchemaVersion: 1},
		{EventType: policyfleet.EventOfferRefused, SchemaVersion: 1},
		{EventType: policyfleet.EventCheckFailed, SchemaVersion: 1},
		{EventType: policyfleet.EventApplyStarted, SchemaVersion: 1},
		{EventType: policyfleet.EventApplyFinished, SchemaVersion: 1},
		{EventType: policyfleet.EventReleaseRefused, SchemaVersion: 1},
		{EventType: policyfleet.EventDriftChecked, SchemaVersion: 1},
		{EventType: policyfleet.EventExemptionMade, SchemaVersion: 1},
		{EventType: policyfleet.EventExemptionExpired, SchemaVersion: 1},
		{EventType: policyfleet.EventExemptionClosed, SchemaVersion: 1},
		{EventType: appliancehsm.EventDestinationSet, SchemaVersion: 1},
		{EventType: appliancehsm.EventJobPlanned, SchemaVersion: 1},
		{EventType: appliancehsm.EventJobReported, SchemaVersion: 1},
		{EventType: appliancehsm.EventRemovalQueued, SchemaVersion: 1},
		{EventType: appliancehsm.EventRemovalMarked, SchemaVersion: 1},
		{EventType: adcsforests.EventForestSaved, SchemaVersion: 1},
		{EventType: adcsforests.EventForestRemoved, SchemaVersion: 1},
		{EventType: adcsforests.EventReadQueued, SchemaVersion: 1},
		{EventType: adcsforests.EventReadPage, SchemaVersion: 1},
		{EventType: adcsforests.EventProgramSaved, SchemaVersion: 1},
		{EventType: adcsforests.EventProgramRemoved, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupDecided, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupStarting, SchemaVersion: 1},
		{EventType: adcsforests.EventGroupOutcome, SchemaVersion: 1},
		{EventType: adcsforests.EventExceptionAccepted, SchemaVersion: 1},
		{EventType: adcsforests.EventAuthorityRetired, SchemaVersion: 1},
		{EventType: estate.EventShareAllowed, SchemaVersion: 1},
		{EventType: estate.EventShareEnded, SchemaVersion: 1},
		{EventType: estate.EventShareFetched, SchemaVersion: 1},
		{EventType: estate.EventShareConfirmed, SchemaVersion: 1},
		{EventType: estate.EventInstallationRegistered, SchemaVersion: 1},
		{EventType: estate.EventInstallationRemoved, SchemaVersion: 1},
		{EventType: estate.EventCollectRequested, SchemaVersion: 1},
		{EventType: estate.EventCollectFailed, SchemaVersion: 1},
		{EventType: estate.EventImportStarted, SchemaVersion: 1},
		{EventType: estate.EventImportChunk, SchemaVersion: 1},
		{EventType: estate.EventImportCompleted, SchemaVersion: 1},
		{EventType: estate.EventConflictDecided, SchemaVersion: 1},
		{EventType: estate.EventViewerSet, SchemaVersion: 1},
		{EventType: pamcases.EventOpened, SchemaVersion: 1},
		{EventType: pamcases.EventPersonSet, SchemaVersion: 1},
		{EventType: pamcases.EventSessionLinked, SchemaVersion: 1},
		{EventType: pamcases.EventSessionUnlinked, SchemaVersion: 1},
		{EventType: pamcases.EventEvidenceAdded, SchemaVersion: 1},
		{EventType: pamcases.EventLineAdded, SchemaVersion: 1},
		{EventType: pamcases.EventNoteAdded, SchemaVersion: 1},
		{EventType: pamcases.EventHoldSet, SchemaVersion: 1},
		{EventType: pamcases.EventSubmitted, SchemaVersion: 1},
		{EventType: pamcases.EventReviewed, SchemaVersion: 1},
		{EventType: pamcases.EventReopened, SchemaVersion: 1},
		{EventType: pamcases.EventLooked, SchemaVersion: 1},
		{EventType: accessreviews.EventCampaignDefined, SchemaVersion: 1},
		{EventType: accessreviews.EventCampaignStopped, SchemaVersion: 1},
		{EventType: accessreviews.EventRoundStarted, SchemaVersion: 1},
		{EventType: accessreviews.EventItemsAdded, SchemaVersion: 1},
		{EventType: accessreviews.EventRoundOpened, SchemaVersion: 1},
		{EventType: accessreviews.EventItemsDecided, SchemaVersion: 1},
		{EventType: accessreviews.EventItemsReassigned, SchemaVersion: 1},
		{EventType: accessreviews.EventWithdrawalChecked, SchemaVersion: 1},
		{EventType: accessreviews.EventNoticeSent, SchemaVersion: 1},
		{EventType: accessreviews.EventRoundClosed, SchemaVersion: 1},
		{EventType: accessreviews.EventDelegationSet, SchemaVersion: 1},
		{EventType: accessreviews.EventDelegationEnded, SchemaVersion: 1},
		{EventType: accessreviews.EventExceptionAsked, SchemaVersion: 1},
		{EventType: accessreviews.EventExceptionRenewed, SchemaVersion: 1},
		{EventType: accessreviews.EventExceptionEnded, SchemaVersion: 1},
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
