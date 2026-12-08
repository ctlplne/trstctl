// SPDX-License-Identifier: BUSL-1.1

// Package eventpolicy registers the privacy policies of the delegation event
// vocabulary. It is separate from delegation because the registry lives in
// internal/events, which links the datastore and broker clients, and delegation
// is linked into the signer (AN-4). The control plane imports it for effect.
package eventpolicy

import (
	"fmt"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/events"
)

// The AGID delegation vocabulary is free core: its closed privacy policies
// register beside the event types, never behind the ee/ seam. Records are
// signed evidence and refuse subject mutation; only the unsigned revocation
// directive carries clearable subject and reason fields.
func init() {
	rejecting := func(shape events.PrivacyPayloadShape) events.PrivacyEventPolicy {
		return events.PrivacyEventPolicy{PayloadShape: shape, RejectSubjectData: true}
	}
	policies := []struct {
		eventType string
		version   int
		policy    events.PrivacyEventPolicy
	}{
		{delegation.TypeDelegationRecorded, delegation.DelegationRecordedSchemaV1, rejecting(events.PrivacyPayloadShapeOf[delegation.DelegationRecordedV1]())},
		{delegation.TypeIssuanceRecorded, delegation.IssuanceRecordedSchemaV1, rejecting(events.PrivacyPayloadShapeOf[delegation.IssuanceRecordedV1]())},
		{delegation.TypeIssuanceReserved, delegation.IssuanceReservedSchemaV1, rejecting(events.PrivacyPayloadShapeOf[delegation.IssuanceReservedV1]())},
		{delegation.TypeRefusalRecorded, delegation.RefusalRecordedSchemaV1, rejecting(events.PrivacyPayloadShapeOf[delegation.RefusalRecordedV1]())},
		{delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV1, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				{Path: "/subject_id", Mode: events.PrivacyFieldIdentityExact},
				{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[delegation.RevocationDirectiveV1](),
		}},
		// C0543: version 2 repeats version 1's field set with the watermark
		// carried as the tenant's keyed stream reference.
		{delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV2, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				{Path: "/subject_id", Mode: events.PrivacyFieldIdentityExact},
				{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[delegation.RevocationDirectiveV2](),
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, p.version, p.policy); err != nil {
			panic(fmt.Sprintf("agentid/delegation: register privacy policy for %s v%d: %v", p.eventType, p.version, err))
		}
	}
}
