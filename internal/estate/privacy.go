// SPDX-License-Identifier: BUSL-1.1

package estate

import "trstctl.com/trstctl/internal/events"

// Keep the exact wire shapes and erasure rules of previously protected events.
func init() {
	register := func(name string, policy events.PrivacyEventPolicy) {
		if err := events.RegisterPrivacyEventPolicy(name, 1, policy); err != nil {
			panic(err)
		}
	}
	register(EventShareAllowed, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ShareAllowed](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/reader", Mode: events.PrivacyFieldIdentityExact},
			{Path: "/center", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventShareFetched, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ShareFetched](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/reader", Mode: events.PrivacyFieldIdentityExact},
		},
	})
	register(EventShareConfirmed, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ShareConfirmed](), RejectSubjectData: true})
	register(EventShareEnded, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ShareEnded](), RejectSubjectData: true})
	register(EventInstallationRegistered, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstallationRegistered](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/name", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/center", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/url", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventInstallationRemoved, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstallationRef](), RejectSubjectData: true})
	register(EventInstallationScheduleSet, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstallationScheduleSet](), RejectSubjectData: true})
	register(EventCollectOnceRequested, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstallationRef](), RejectSubjectData: true})
	register(EventCollectStarted, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[CollectStarted](), RejectSubjectData: true})
	register(EventCollectRequested, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[InstallationRef](), RejectSubjectData: true})
	register(EventCollectFailed, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[CollectFailed](), RejectSubjectData: true})
	register(EventImportStarted, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ImportStarted](), RejectSubjectData: true})
	register(EventImportChunk, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ImportChunk](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/facts/*/owner", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/facts/*/name", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/facts/*/subject", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/facts/*/locations/*", Mode: events.PrivacyFieldSubjectToken},
		},
	})
	register(EventImportCompleted, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ImportCompleted](), RejectSubjectData: true})
	register(EventConflictDecided, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ConflictDecided](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/value", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/considered/*", Mode: events.PrivacyFieldSubjectToken},
			{Path: "/reason", Mode: events.PrivacyFieldFreeTextClear},
		},
	})
	register(EventViewerSet, events.PrivacyEventPolicy{PayloadShape: events.PrivacyPayloadShapeOf[ViewerSet](),
		Rules: []events.PrivacyFieldRule{
			{Path: "/subject", Mode: events.PrivacyFieldIdentityExact},
		},
	})
}
