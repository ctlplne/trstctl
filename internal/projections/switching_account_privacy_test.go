// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestSwitchingAccountOrderStaysInItsOwnEventVersion(t *testing.T) {
	file := SwitchingFileImportStarted{ID: "import", Name: "Payments", Format: "trstctl.switching-export/v1", Counts: map[string]int{}, GapCounts: map[string]int{}, CreatedBy: "operator"}
	imported := SwitchingImportStarted{SwitchingFileImportStarted: file}
	order := store.SwitchingAccountOrder{RunID: "run", OrderID: "10", Fingerprint: "fingerprint", OwnerID: "owner"}
	for _, tc := range []struct {
		name    string
		version int
		order   *store.SwitchingAccountOrder
		want    bool
	}{
		{"original file import", 1, nil, true},
		{"original version cannot carry an account order", 1, &order, false},
		{"account order", 2, &order, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imported.AccountOrder = tc.order
			data, err := json.Marshal(imported)
			if err != nil {
				t.Fatal(err)
			}
			err = events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportStarted, SchemaVersion: tc.version, Data: data})
			if (err == nil) != tc.want {
				t.Fatalf("version %d accepted=%v: %v", tc.version, err == nil, err)
			}
		})
	}
}
