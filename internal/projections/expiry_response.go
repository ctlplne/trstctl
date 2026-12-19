// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const EventExpiryResponse = "notification.expiry.response"

const EventExpiryCoverageChanged = "notification.expiry.coverage_changed"

func init() {
	knownSchemaVersions[EventExpiryResponse] = map[int]bool{1: true}
	knownSchemaVersions[EventExpiryCoverageChanged] = map[int]bool{1: true}
}

func (p *Projector) applyExpiryCoverageTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var d store.ExpiryCoverageChanged
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return err
	}
	return p.store.ApplyExpiryCoverageTx(ctx, tx, e.TenantID, e.ID, e.Sequence, d)
}

func (p *Projector) applyExpiryResponseTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var d store.ExpiryDecision
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return err
	}
	return p.store.ApplyExpiryDecisionTx(ctx, tx, e.TenantID, d, e.Sequence)
}

func addExpiryResponsePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	policies[privacyEventPolicyKey{EventExpiryCoverageChanged, 1}] = privacyRules(
		privacyRule("/responder_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/actor_ref", events.PrivacyFieldOpaqueExact),
	)
	policies[privacyEventPolicyKey{EventExpiryResponse, 1}] = privacyRules(
		privacyRule("/recovery/applications/*/identity_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/applications/*/successor_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/applications/*/review_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/applications/*/servers", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/applications/*/evidence_sha256", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/state", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/version", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/identity_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/successor_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/review_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/servers", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/evidence_sha256", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/resolved_at", events.PrivacyFieldOpaqueExact),
		privacyRule("/recovery/reopened_at", events.PrivacyFieldOpaqueExact),
		privacyRule("/notice_key", events.PrivacyFieldOpaqueExact),
		privacyRule("/certificate_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/owner_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/state", events.PrivacyFieldOpaqueExact),
		privacyRule("/at", events.PrivacyFieldOpaqueExact),
		privacyRule("/actor_ref", events.PrivacyFieldOpaqueExact),
		privacyRule("/next_key", events.PrivacyFieldOpaqueExact),
		privacyRule("/next_position", events.PrivacyFieldOpaqueExact),
		privacyRule("/next_binding", events.PrivacyFieldOpaqueExact),
		privacyRule("/next_ref", events.PrivacyFieldOpaqueExact),
		privacyRule("/next_due", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/owner_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/from_interim", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/assignment", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/ownership/identity_id", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/ownership/sequence", events.PrivacyFieldOpaqueExact),
		privacyRule("/transfer/ownership/interim", events.PrivacyFieldOpaqueExact),
	)
}
func addExpiryResponsePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventExpiryCoverageChanged, 1}] = privacyPayloadShape[store.ExpiryCoverageChanged]()
	shapes[privacyEventPolicyKey{EventExpiryResponse, 1}] = privacyPayloadShape[store.ExpiryDecision]()
}
