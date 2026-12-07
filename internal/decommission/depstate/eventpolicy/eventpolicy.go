// SPDX-License-Identifier: BUSL-1.1

// Package eventpolicy registers the privacy policies of the depstate event
// vocabulary. It is separate from depstate because the registry lives in
// internal/events, which links the datastore and broker clients, and depstate
// is linked into the signer (AN-4). The control plane imports it for effect.
package eventpolicy

import (
	"fmt"

	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/events"
)

// VDEC is free core. Dependency and completion events are not signed artifacts:
// stable object identifiers can carry an erased identity token, while free-form
// release reasons are cleared as one field. Registered beside the event types,
// never behind the ee/ seam.
func init() {
	token := func(path string) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: events.PrivacyFieldSubjectToken}
	}
	policies := []struct {
		eventType string
		policy    events.PrivacyEventPolicy
	}{
		{depstate.TypeDependencyRegistered, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{token("/key_id"), token("/dependent/id")},
			PayloadShape: events.PrivacyPayloadShapeOf[depstate.DependencyRegisteredV1](),
		}},
		{depstate.TypeDependencyReleased, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{token("/key_id"), token("/dependent/id"),
				{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear}},
			PayloadShape: events.PrivacyPayloadShapeOf[depstate.DependencyReleasedV1](),
		}},
		{depstate.TypeDependencyErasureDesignated, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{token("/key_id"), token("/dependent/id"), token("/designation_ref")},
			PayloadShape: events.PrivacyPayloadShapeOf[depstate.DependencyErasureDesignatedV1](),
		}},
		{depstate.TypeReprotectionCompleted, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{token("/key_id"), token("/dependent/id"), token("/successor_key_id"),
				token("/credential_supersession/old_credential_id"),
				token("/credential_supersession/new_credential_id")},
			PayloadShape: events.PrivacyPayloadShapeOf[depstate.ReprotectionCompletedV1](),
		}},
		{depstate.TypeRevocationCompleted, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{token("/key_id"), token("/dependent/id"), token("/destination")},
			PayloadShape: events.PrivacyPayloadShapeOf[depstate.RevocationCompletedV1](),
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, depstate.SchemaV1, p.policy); err != nil {
			panic(fmt.Sprintf("vdec depstate: register privacy policy for %s: %v", p.eventType, err))
		}
	}
}
