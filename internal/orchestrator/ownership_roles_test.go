// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

func TestRoleSentenceNamesWhoAskedWhatForAndTheDeputy(t *testing.T) {
	owner := store.Owner{ID: "o1", Name: "Booking"}
	people := []notify.NamedPerson{
		{Role: notify.RoleOwner, DisplayName: "Ana", Email: "ana@lab.example"},
		{Role: notify.RoleBackup, DisplayName: "Ben", Email: "ben@lab.example"},
	}
	responsibility := store.OwnerResponsibility{Certificates: 3, Names: []string{"booking.trial.test"}}
	got := roleSentence(owner, people[0], people, "Cy", responsibility)
	for _, want := range []string{"Cy named you responsible for booking.trial.test and 2 more.", "Your deputy is Ben.", "to accept, or say why not"} {
		if !strings.Contains(got, want) {
			t.Errorf("owner request lacks %q: %s", want, got)
		}
	}
	deputy := roleSentence(owner, people[1], people, "", store.OwnerResponsibility{Certificates: 1, Names: []string{"booking.trial.test"}})
	for _, want := range []string{"An administrator named you responsible for booking.trial.test.", "You are the deputy of Ana."} {
		if !strings.Contains(deputy, want) {
			t.Errorf("deputy request lacks %q: %s", want, deputy)
		}
	}
	if strings.Contains(deputy, "and 0 more") {
		t.Errorf("a single asset is counted as more: %s", deputy)
	}
}

func TestRoleRequestMailGoesToTheNamedPersonOnceAndKeepsTheirAddressOutOfTheKey(t *testing.T) {
	owner := store.Owner{ID: "o1", Name: "Booking"}
	person := notify.NamedPerson{Role: notify.RoleOwner, PersonRef: "ref-ana", DisplayName: "Ana", Email: "ana@lab.example"}
	entry, err := ownerRoleRequestEntry("tenant-1", "event-1", owner, person, []notify.NamedPerson{person}, "Cy", store.OwnerResponsibility{Certificates: 1, Names: []string{"booking.trial.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if entry.Destination != notify.DestinationOwnership || entry.IdempotencyKey != "ownership-role:event-1" || strings.Contains(entry.IdempotencyKey+entry.EffectLane, "ana@") {
		t.Fatalf("a request must queue once per event on the ownership channel, without the address in its keys: %+v", entry)
	}
	var alert notify.Alert
	if err := json.Unmarshal(entry.Payload, &alert); err != nil {
		t.Fatal(err)
	}
	if alert.Kind != notify.KindOwnershipRoleRequest || alert.Recipient == nil || alert.Recipient.Email != "ana@lab.example" || len(alert.EscalationRecipients) != 0 {
		t.Fatalf("the request must be addressed to the named person alone: %+v", alert)
	}
	declined, err := ownerRoleDeclinedEntry("tenant-1", owner, person, "Cy", "cy@lab.example", "Not mine.", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	var told notify.Alert
	if err := json.Unmarshal(declined.Payload, &told); err != nil {
		t.Fatal(err)
	}
	if told.Recipient == nil || told.Recipient.Email != "cy@lab.example" || strings.Contains(told.Detail, "Not mine.") {
		t.Fatalf("a decline goes to the person who assigned, and the reason stays in the console: %+v", told)
	}
}
