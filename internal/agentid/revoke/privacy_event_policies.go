// SPDX-License-Identifier: BUSL-1.1

package revoke

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// terminalPrivacyPayload mirrors the wire shape of the terminal event body.
type terminalPrivacyPayload struct {
	DirectiveID string            `json:"directive_id"`
	Aggregate   AggregateEvidence `json:"aggregate"`
}

// Agent revocation (AGID) is free core: its policies register with the event
// types they guard, never behind the ee/ seam. The interval event is unsigned
// and can pseudonymize its subject; effect and terminal artifacts are signed
// evidence and refuse mutation.
func init() {
	policies := []struct {
		eventType string
		version   int
		policy    events.PrivacyEventPolicy
	}{
		{TypeRevocationEffectRecorded, RevocationEffectSchemaV1, events.PrivacyEventPolicy{
			PayloadShape: events.PrivacyPayloadShapeOf[CompletionEvidence](), RejectSubjectData: true,
		}},
		{TypeRevocationIntervalExceeded, RevocationIntervalExceededSchemaV1, events.PrivacyEventPolicy{
			Rules:        []events.PrivacyFieldRule{{Path: "/subject_id", Mode: events.PrivacyFieldIdentityExact}},
			PayloadShape: events.PrivacyPayloadShapeOf[IntervalExceededPayload](),
		}},
		{TypeRevocationTerminal, RevocationTerminalSchemaV1, events.PrivacyEventPolicy{
			PayloadShape: events.PrivacyPayloadShapeOf[terminalPrivacyPayload](), RejectSubjectData: true,
		}},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, p.version, p.policy); err != nil {
			panic(fmt.Sprintf("agentid/revoke: register privacy policy for %s v%d: %v", p.eventType, p.version, err))
		}
	}
}
