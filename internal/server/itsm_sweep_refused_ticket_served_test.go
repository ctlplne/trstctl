// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A person closed one ticket, the ticket system refused it, and the case got worse. The ticket can
// still be closed, and the upkeep of every other ticket of the organization goes on.
func TestOneRefusedTicketDoesNotStopTheUpkeepOfTheOthers(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	step := func(s projections.ITSMTicketRecorded) {
		t.Helper()
		s.System = itsm.Jira
		if err := h.srv.orch.RecordTicketStep(ctx, h.tenant, s); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // the list is in the order of opening
	}
	for i, id := range []string{"ticket-one", "ticket-two"} {
		step(projections.ITSMTicketRecorded{TicketID: id, Step: store.ITSMStepOpening, ChannelID: "jira", CaseKey: "certificate:" + uuid.NewString(),
			Generation: 1, Mark: 1, Summary: id})
		step(projections.ITSMTicketRecorded{TicketID: id, Step: store.ITSMStepOpened, ChannelID: "jira", Source: "channel",
			URL: "https://jira.test", ExternalID: "1000" + string(rune('1'+i)), Number: "SEC-" + string(rune('1'+i)), State: "To Do"})
	}
	if _, err := h.srv.orch.CloseTicket(ctx, h.tenant, "ticket-one", "Replaced it.", ""); err != nil {
		t.Fatal(err)
	}
	step(projections.ITSMTicketRecorded{TicketID: "ticket-one", Step: store.ITSMStepFailed, Reason: "The ticket system refused the request (HTTP 403)."})
	step(projections.ITSMTicketRecorded{TicketID: "ticket-one", Step: store.ITSMStepNoted, Mark: 2, AlertRef: "worse"})

	// Both certificates are gone: both cases are over.
	err := h.srv.sweepTenantTickets(ctx, h.tenant, time.Now().UTC())
	two, found, readErr := h.store.GetITSMTicket(ctx, h.tenant, "ticket-two")
	if readErr != nil || !found {
		t.Fatalf("read: %v %v", found, readErr)
	}
	if !two.CaseEnded {
		t.Errorf("the second ticket is never closed, because the first one cannot be: %v", err)
	}
	// The first one is asked to close again, as a new request beside the refused one.
	one, found, readErr := h.store.GetITSMTicket(ctx, h.tenant, "ticket-one")
	if readErr != nil || !found {
		t.Fatalf("read: %v %v", found, readErr)
	}
	if err != nil || !one.CaseEnded || one.Status != store.ITSMTicketClosing {
		t.Errorf("after the refusal the first ticket is %q, its case ended: %v; the pass ended with %v", one.Status, one.CaseEnded, err)
	}
}
