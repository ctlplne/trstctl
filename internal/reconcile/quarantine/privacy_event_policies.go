// SPDX-License-Identifier: BUSL-1.1

package quarantine

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// XREC quarantine is free core. Unsigned containment explanations have their
// exact text fields classified so erasure can clear them without changing
// state semantics; the completion record is signed and refuses mutation.
func init() {
	policies := []struct {
		eventType string
		policy    events.PrivacyEventPolicy
	}{
		{EventTypeEntered, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear}},
			PayloadShape: events.PrivacyPayloadShapeOf[Entered](),
		}},
		{EventTypeRefused, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				{Path: "/identity_id", Mode: events.PrivacyFieldIdentityExact},
				{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[Refused](),
		}},
		{EventTypeCompleted, events.PrivacyEventPolicy{
			PayloadShape: events.PrivacyPayloadShapeOf[Completed](), RejectSubjectData: true,
		}},
		{EventTypeReleased, events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				{Path: "/justification_ref", Mode: events.PrivacyFieldSubjectToken},
				{Path: "/release_reason_text", Mode: events.PrivacyFieldFreeTextClear},
			},
			PayloadShape: events.PrivacyPayloadShapeOf[Released](),
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, 1, p.policy); err != nil {
			panic(fmt.Sprintf("xrec quarantine: register privacy policy for %s: %v", p.eventType, err))
		}
	}
}
