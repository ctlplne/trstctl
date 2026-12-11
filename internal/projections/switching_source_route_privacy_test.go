// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

func TestSourceRouteErasureKeepsTheRequiredChoices(t *testing.T) {
	const subject = "buyer-admin@example.test"
	row := store.SwitchingImportRow{Row: 1, Outcome: "mapped", Gaps: []string{}, SANs: []string{}, Endpoints: []string{}}
	payload := SwitchingImportRowsRecorded{ImportID: "import", Rows: []store.SwitchingImportRow{row}}
	encode := func() []byte {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if err := events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportRowsRecorded, SchemaVersion: 1, Data: encode()}); err != nil {
		t.Fatal(err)
	}
	payload.Rows[0].SourceRoute = &switchkit.SourceRoute{PolicyNamed: true, CAAccountNamed: true, Policy: "Policy " + subject, CAAccount: subject, DeploymentTarget: "Payments east"}
	raw := encode()
	if err := events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportRowsRecorded, SchemaVersion: 1, Data: raw}); err == nil {
		t.Fatal("a historical event accepted the new source route")
	}
	if err := events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportRowsRecorded, SchemaVersion: SwitchingSourceRouteVersion, Data: raw}); err != nil {
		t.Fatal(err)
	}
	scrubbed, changed, err := events.PseudonymizeEventDataForSubject(raw, "tenant", subject, EventSwitchingImportRowsRecorded, SwitchingSourceRouteVersion)
	if err != nil || !changed || bytes.Contains(scrubbed, []byte(subject)) {
		t.Fatalf("remove personal names: changed=%v err=%v", changed, err)
	}
	var after SwitchingImportRowsRecorded
	if err := json.Unmarshal(scrubbed, &after); err != nil {
		t.Fatal(err)
	}
	source := after.Rows[0].SourceRoute
	if source == nil || !source.PolicyNamed || !source.CAAccountNamed || source.Policy != "" || source.CAAccount != "" || source.DeploymentTarget != "Payments east" {
		t.Fatalf("privacy erasure changed a mandatory choice or unrelated target: %+v", source)
	}
}

func TestInventoryOnlySourceRouteRetainsItsRestrictionThroughErasure(t *testing.T) {
	const subject = "former.owner@example.test"
	row := store.SwitchingImportRow{Row: 1, Outcome: "mapped_with_gaps", Gaps: []string{}, SANs: []string{}, Endpoints: []string{}, SourceRoute: &switchkit.SourceRoute{Policy: subject, PolicyNamed: true, InventoryOnly: true}}
	raw, err := json.Marshal(SwitchingImportRowsRecorded{ImportID: "import", Rows: []store.SwitchingImportRow{row}})
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, SwitchingSourceRouteVersion} {
		err := events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportRowsRecorded, SchemaVersion: version, Data: raw})
		if err == nil {
			t.Fatalf("historical schema %d admitted a new transfer restriction", version)
		}
	}
	if err := events.ValidateRegisteredEventPayload(events.Event{Type: EventSwitchingImportRowsRecorded, SchemaVersion: SwitchingInventoryOnlyVersion, Data: raw}); err != nil {
		t.Fatal(err)
	}
	after, changed, err := events.PseudonymizeEventDataForSubject(raw, "tenant", subject, EventSwitchingImportRowsRecorded, SwitchingInventoryOnlyVersion)
	var recovered SwitchingImportRowsRecorded
	if err != nil || !changed || bytes.Contains(after, []byte(subject)) || json.Unmarshal(after, &recovered) != nil || len(recovered.Rows) != 1 || recovered.Rows[0].SourceRoute == nil || !recovered.Rows[0].SourceRoute.InventoryOnly {
		t.Fatalf("privacy erasure must keep a watch-only certificate from being transferred: %v", err)
	}
}
