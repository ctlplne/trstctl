// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	gouuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

// N0261: the waiting set is read page after page, so requests behind a full
// page of undecided tickets are reached.
func TestN0261WaitingTicketRequestsPageThroughTheWholeSet(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedAgentJobTenant(t, ctx, st, tenantA)
	const source, table = "servicenow:prod", "change_request"
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	want := make([]string, 0, 7)
	for i := 0; i < 7; i++ {
		id := gouuid.NewString()
		created := base.Add(time.Duration(i/2) * time.Second) // pairs share a timestamp: the id breaks the tie
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{
				ID: id, TenantID: tenantA, Subject: fmt.Sprintf("n0261-%d.example.test", i), Requester: "requester",
				Origin: ticketintake.SystemServiceNow, TicketSource: source, TicketRef: fmt.Sprintf("%s:CHG%04d", table, i),
				ExpiresAt: base.Add(48 * time.Hour), CreatedAt: created,
			})
		}); err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}
	seen := map[string]int{}
	var after store.IssuanceRequest
	for pass := 0; pass < 4; pass++ {
		page, err := st.IssuanceRequestsAwaitingTicketAfter(ctx, tenantA, source, table, after.CreatedAt, after.ID, 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page {
			seen[r.ID]++
		}
		if len(page) < 3 {
			break
		}
		after = page[len(page)-1]
	}
	for _, id := range want {
		if seen[id] != 1 {
			t.Fatalf("request %s was read %d times across the pages, want once: %v", id, seen[id], seen)
		}
	}
	first, err := st.IssuanceRequestsAwaitingTicket(ctx, tenantA, source, table, 3)
	if err != nil || len(first) != 3 {
		t.Fatalf("first page = %d %v", len(first), err)
	}
}
