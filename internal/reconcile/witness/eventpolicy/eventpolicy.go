// SPDX-License-Identifier: BUSL-1.1

// Package eventpolicy registers the privacy policies of the witness event
// vocabulary. It is separate from witness because the registry lives in
// internal/events, which links the datastore and broker clients, and witness
// is linked into the signer (AN-4). The control plane imports it for effect.
package eventpolicy

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/reconcile/witness"
)

// XREC witness records are signed artifacts that refuse subject-bearing
// mutation. Free core: registered with the event types, not behind ee/.
func init() {
	policies := []struct {
		eventType string
		shape     events.PrivacyPayloadShape
	}{
		{witness.EventTypeWitnessRecorded, events.PrivacyPayloadShapeOf[witness.WitnessRecorded]()},
		{witness.EventTypeWitnessCountersigned, events.PrivacyPayloadShapeOf[witness.WitnessCountersigned]()},
		{witness.EventTypeWitnessDisputed, events.PrivacyPayloadShapeOf[witness.WitnessDisputed]()},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, 1, events.PrivacyEventPolicy{
			PayloadShape: p.shape, RejectSubjectData: true,
		}); err != nil {
			panic(fmt.Sprintf("xrec witness: register privacy policy for %s: %v", p.eventType, err))
		}
	}
}
