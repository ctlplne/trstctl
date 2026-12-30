// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import "trstctl.com/trstctl/internal/events"

// Keep the exact wire shapes and erasure rules of previously protected events.
func init() {
	register := func(name string, policy events.PrivacyEventPolicy) {
		if err := events.RegisterPrivacyEventPolicy(name, 1, policy); err != nil {
			panic(err)
		}
	}
	register(EventInstanceSaved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceSaved](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/settings/username", Mode: events.PrivacyFieldIdentityExact},
			{Path: "/settings/name", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventCreateAttempted, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[CreateAttempt](), RejectSubjectData: true})
	register(EventInstancePreviewed, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceRef](), RejectSubjectData: true})
	register(EventInstanceEnabled, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceRef](), RejectSubjectData: true})
	register(EventInstanceDisabled, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceRef](), RejectSubjectData: true})
	register(EventInstanceRemoved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceRef](), RejectSubjectData: true})
	register(EventInstanceState, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstanceStateRecorded](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/last_error", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
	register(EventItemRecorded, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[Item](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/name", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/written/*", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/kept/*", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/conflicts/*/ours", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/conflicts/*/theirs", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/error", Mode: events.PrivacyFieldFreeTextClear},
			{Path: "/decision/reason", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
}
