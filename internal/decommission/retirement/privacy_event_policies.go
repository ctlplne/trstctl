// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// VDEC is free core: the retirement events register their closed privacy
// policies beside their types, never behind the ee/ seam. Schema 2 names the
// frozen prefix by the tenant's own event ordinal and keeps schema 1's rules.
func init() {
	opaque := func(path string) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: events.PrivacyFieldOpaqueExact}
	}
	requested := func() events.PrivacyEventPolicy {
		return events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				opaque("/tenant_id"), opaque("/key_id"), opaque("/signer_handle"), opaque("/required_set"),
				opaque("/required_set_digest"), opaque("/audit_chain_head"), opaque("/completion_events_digest"),
				opaque("/revocation_completion_digest"), opaque("/key_class"),
				{Path: "/approvals/*", Mode: events.PrivacyFieldIdentityExact},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[RequestedV1](),
		}
	}
	refused := func() events.PrivacyEventPolicy {
		return events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				opaque("/tenant_id"), opaque("/key_id"), opaque("/command_event_id"),
				opaque("/refusal_record"), opaque("/signer_evidence"),
			},
			PayloadShape: events.PrivacyPayloadShapeOf[RefusedV1](),
		}
	}
	policies := []struct {
		eventType string
		version   int
		policy    events.PrivacyEventPolicy
	}{
		{TypeRetirementRequested, SchemaV1, requested()},
		{TypeRetirementRequested, SchemaV2, requested()},
		{TypeRetirementRetryRequested, SchemaV1, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				opaque("/tenant_id"), opaque("/key_id"), opaque("/command_event_id"), opaque("/payload_sha256"),
				opaque("/request_key"),
				{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
				{Path: "/actor", Mode: events.PrivacyFieldIdentityExact},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[RetryRequestedV1](),
		}},
		{TypeRetirementRefused, SchemaV1, refused()},
		{TypeRetirementRefused, SchemaV2, refused()},
		{TypeDestructionRecorded, SchemaV1, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				opaque("/tenant_id"), opaque("/key_id"), opaque("/command_event_id"), opaque("/record"),
			},
			PayloadShape: events.PrivacyPayloadShapeOf[RecordedV1](),
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, p.version, p.policy); err != nil {
			panic(fmt.Sprintf("vdec retirement: register privacy policy for %s v%d: %v", p.eventType, p.version, err))
		}
	}
}
