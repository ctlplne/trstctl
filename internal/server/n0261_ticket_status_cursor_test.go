// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// N0261: a full page moves the approval read on; a short page ends the turn.
func TestN0261TicketStatusCursorAdvancesOnlyPastAFullPage(t *testing.T) {
	at := time.Now().UTC()
	page := []store.IssuanceRequest{{ID: "a", CreatedAt: at}, {ID: "b", CreatedAt: at.Add(time.Second)}}
	if next, more := nextTicketStatusCursor(page, 2); !more || next.id != "b" || !next.createdAt.Equal(at.Add(time.Second)) {
		t.Fatalf("a full page = %+v more=%v, want the cursor after its last request", next, more)
	}
	if next, more := nextTicketStatusCursor(page, 3); more || next.id != "" {
		t.Fatalf("a short page = %+v more=%v, want the turn to end", next, more)
	}
	if _, more := nextTicketStatusCursor(nil, 3); more {
		t.Fatal("an empty page kept a cursor")
	}
}
