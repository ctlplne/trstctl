// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import "trstctl.com/trstctl/internal/events"

// Keep the exact wire shapes and erasure rules of previously protected events.
func init() {
	register := func(name string, policy events.PrivacyEventPolicy) {
		if err := events.RegisterPrivacyEventPolicy(name, 1, policy); err != nil {
			panic(err)
		}
	}
	register(EventForestSaved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ForestSaved](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/name", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventForestRemoved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ForestRef](), RejectSubjectData: true})
	register(EventScheduleSet, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ScheduleSet](), RejectSubjectData: true})
	register(EventReadAuthorized, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ReadAuthorized](), RejectSubjectData: true})
	register(EventReadQueued, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ReadQueued](), RejectSubjectData: true})
	register(EventReadPage, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ReadPage](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/report/certificates/*/requester", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/report/certificates/*/common_name", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventProgramSaved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ProgramSaved](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/name", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/plan/groups/*/name", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/plan/groups/*/approver", Mode: events.PrivacyFieldIdentityExact},
			{Path: "/plan/writers/*/*", Mode: events.PrivacyFieldIdentityExact},
		},
	})
	register(EventProgramRemoved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ProgramRef](), RejectSubjectData: true})
	register(EventGroupDecided, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[GroupDecided](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
	register(EventGroupStarting, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[GroupStarting](), RejectSubjectData: true})
	register(EventGroupOutcome, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[GroupOutcome](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/detail", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
	register(EventExceptionAccepted, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ExceptionAccepted](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
	register(EventAuthorityRetired, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[AuthorityRetired](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/criteria/*/detail", Mode: events.PrivacyFieldFreeTextClear},
			{Path: "/criteria/*/step", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
}
