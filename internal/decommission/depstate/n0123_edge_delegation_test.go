// SPDX-License-Identifier: BUSL-1.1

package depstate

import (
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/eventspec"
)

func TestN0123EdgeDelegationIsCADependencyUntilRevoked(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const caID = "22222222-2222-4222-8222-222222222222"
	issued := eventspec.Event{Type: caevent.EventEdgeDelegationIssued, TenantID: tenant, SchemaVersion: 2,
		ID: "e1", Sequence: 5, Data: []byte(`{"id":"del-1","ca_id":"` + caID + `","serial":"0a"}`)}
	revoked := eventspec.Event{Type: "edge.delegation.revoked", TenantID: tenant, SchemaVersion: 1,
		ID: "e2", Sequence: 6, Data: []byte(`{"id":"del-1","ca_id":"` + caID + `","serial":"0a"}`)}
	want := []Dependent{{Class: DependentCredential, ID: "edge-delegation:del-1"}}

	found := false
	for _, typ := range CARegistrationEventTypes() {
		found = found || typ == caevent.EventEdgeDelegationIssued
	}
	if !found {
		t.Fatal("registration event set omits edge delegation")
	}
	state, err := Fold([]eventspec.Event{issued})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := state.Lookup(tenant, caID)
	if !ok || !reflect.DeepEqual(got.Registered, want) || len(got.Accounted) != 0 {
		t.Fatalf("edge sub-CA must block retirement: found=%t %+v", ok, got)
	}
	state, err = Fold([]eventspec.Event{issued, revoked})
	if err != nil {
		t.Fatal(err)
	}
	got, _ = state.Lookup(tenant, caID)
	if !reflect.DeepEqual(got.Released, want) || !reflect.DeepEqual(got.Accounted, want) {
		t.Fatalf("revocation must release the dependent: %+v", got)
	}
	f := NewKeyFolder(tenant, caID)
	if err := f.Apply(issued); err != nil {
		t.Fatal(err)
	}
	if err := f.Apply(revoked); err != nil {
		t.Fatal(err)
	}
}
