// SPDX-License-Identifier: BUSL-1.1

package rounds

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// XREC is free core: its round events are signed witness artifacts that refuse
// subject-bearing mutation, and their policies register with the event types
// rather than behind the ee/ seam.
func init() {
	rejecting := func(shape events.PrivacyPayloadShape) events.PrivacyEventPolicy {
		return events.PrivacyEventPolicy{PayloadShape: shape, RejectSubjectData: true}
	}
	policies := []struct {
		eventType string
		policy    events.PrivacyEventPolicy
	}{
		{EventTypeRoundInitiated, rejecting(events.PrivacyPayloadShapeOf[RoundInitiated]())},
		{EventTypeRoundAgreement, rejecting(events.PrivacyPayloadShapeOf[RoundAgreement]())},
		{EventTypeRoundStaleness, rejecting(events.PrivacyPayloadShapeOf[StalenessDivergence]())},
		{EventTypeRoundWitnessFailed, rejecting(events.PrivacyPayloadShapeOf[WitnessFailure]())},
		{EventTypeRoundPlaneFailed, rejecting(events.PrivacyPayloadShapeOf[PlaneFailure]())},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, 1, p.policy); err != nil {
			panic(fmt.Sprintf("xrec rounds: register privacy policy for %s: %v", p.eventType, err))
		}
	}
}
