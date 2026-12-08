// SPDX-License-Identifier: BUSL-1.1

package reprotect

import (
	"fmt"

	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/events"
)

// VDEC is free core: the reprotection credential events register their closed
// privacy policies beside their types, never behind the ee/ seam.
func init() {
	token := func(path string) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: events.PrivacyFieldSubjectToken}
	}
	opaque := func(path string) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: events.PrivacyFieldOpaqueExact}
	}
	policies := []struct {
		eventType string
		policy    events.PrivacyEventPolicy
	}{
		{TypeCredentialSupersession, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{token("/OldCredentialID"), token("/NewCredentialID"), token("/SuccessorKeyID")},
			PayloadShape: events.PrivacyPayloadShapeOf[CredentialSupersession](),
		}},
		{TypeCredentialPlan, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				opaque("/job/tenant_id"), opaque("/job/key_id"), opaque("/job/dependent/id"),
				opaque("/successor_authority_id"), opaque("/target_id"), opaque("/required_agent_id"),
				opaque("/verify_address"), opaque("/verify_server_name"),
			},
			PayloadShape: events.PrivacyPayloadShapeOf[CredentialPlan](),
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, depstate.SchemaV1, p.policy); err != nil {
			panic(fmt.Sprintf("vdec reprotect: register privacy policy for %s: %v", p.eventType, err))
		}
		// C0543: version 2 of the plan names the ledger position by reference
		// in the same field; the field set and shape are unchanged.
		if p.eventType == TypeCredentialPlan {
			if err := events.RegisterPrivacyEventPolicy(p.eventType, CredentialPlanRefSchemaVersion, p.policy); err != nil {
				panic(fmt.Sprintf("vdec reprotect: register privacy policy for %s v%d: %v", p.eventType, CredentialPlanRefSchemaVersion, err))
			}
		}
	}
}
