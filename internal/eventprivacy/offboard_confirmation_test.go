// SPDX-License-Identifier: BUSL-1.1

package eventprivacy_test

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
)

func TestOffboardConfirmationIsAnActorFreePairOfSourcePositions(t *testing.T) {
	const requestID = "12cc0357-14bc-41b0-843a-16dca8d97dec"
	valid := events.Event{ID: eventprivacy.OffboardCompletionPrefix + requestID,
		Type: eventprivacy.ProviderErasureCompleted, TenantID: "96a0a166-0728-4455-b918-0ccb5ca87891",
		SchemaVersion: 2, Sequence: 15, Data: []byte(`{"request_sequence":4,"offboard_sequence":14}`)}
	got, id, err := eventprivacy.ParseOffboardConfirmation(valid)
	if err != nil || got.RequestSequence != 4 || got.OffboardSequence != 14 || id != requestID {
		t.Fatalf("read retained confirmation: %+v %q %v", got, id, err)
	}
	for name, change := range map[string]func(*events.Event){
		"actor": func(e *events.Event) { e.Actor = &events.Actor{Subject: "operator"} },
		"additional field": func(e *events.Event) {
			e.Data = []byte(`{"request_sequence":4,"offboard_sequence":14,"customer":"example"}`)
		},
		"zero request":              func(e *events.Event) { e.Data = []byte(`{"request_sequence":0,"offboard_sequence":14}`) },
		"reversed order":            func(e *events.Event) { e.Data = []byte(`{"request_sequence":14,"offboard_sequence":4}`) },
		"receipt precedes deletion": func(e *events.Event) { e.Sequence = 12 },
		"other operation":           func(e *events.Event) { e.Type = eventprivacy.ProviderErasureRequested },
		"historical schema":         func(e *events.Event) { e.SchemaVersion = 1 },
		"missing request identity":  func(e *events.Event) { e.ID = eventprivacy.OffboardCompletionPrefix },
		"reserved partition":        func(e *events.Event) { e.TenantID = events.ProviderAuthorityTenantID },
		"erased content":            func(e *events.Event) { e.SensitiveErased = true },
	} {
		t.Run(name, func(t *testing.T) {
			event := valid
			change(&event)
			if _, _, err := eventprivacy.ParseOffboardConfirmation(event); !errors.Is(err, eventprivacy.ErrSource) {
				t.Fatalf("unexpected confirmation error: %v", err)
			}
		})
	}
}
